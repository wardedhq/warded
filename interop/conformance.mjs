// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors
//
// Cross-implementation conformance check: runs the Go and TypeScript
// verifier CLIs on every shared test vector (canonical: `canonicalize`;
// agreement: `verify`; negotiation: `verify-negotiation`, RFC-0005; keys:
// `keys`, RFC-0002 §8; request: `verify-request`, RFC-0007; snapshots: `keys
// check-snapshot` and `keys snapshot`, RFC-0002 §8.1 and §8.2) and fails if
// their outputs or exit codes differ from each other or from the expected
// results. A vector with a supplied key history (RFC-0002 §6.6) is run with
// `--key-events` and `--key-snapshot`, and may expect a usage error (exit
// 64, no output). For `verify-request` it also compares the owner and server
// labels that both CLIs print on stderr (RFC-0007 §11.9) and the exit code
// 3 of a VALID result that names another owner or server. `keys merge`,
// assembler tooling of the Go CLI only (RFC-0002 §5.9), is run on the Go
// CLI only; both CLIs verify what it produces. It also checks the frozen
// continuity fixtures that `index.json` lists under `continuity` (RFC-0004
// §4.1.1 S5): their bytes against the manifest digests and version_ids,
// both CLIs' `canonicalize` against their bytes, and the vectors that name
// them in their descriptor's `fixture` member. Last, it checks the
// properties of a supplied key history (testvectors/README.md, "Required
// coverage for M6 key snapshots") on inputs built from the vectors.
//
// Usage: node interop/conformance.mjs <go-warded-verify-binary> [testvectors-dir]

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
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
  'key_snapshots', 'delegation_revocation', 'authority', 'dependency_check', 'supersession',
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
const HASHREF = /^sha256:[0-9a-f]{64}$/;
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
// A list of distinct snapshot_ids in byte order (RFC-0002 §7.5).
const isSnapshotList = (l) => Array.isArray(l) && l.every((x, i, a) => typeof x === 'string' && HASHREF.test(x) && (i === 0 || a[i - 1] < x));
// Key sets of the `identities`, `key_basis` and `key_freshness` elements of
// a result, and the form of its `key_snapshots`: null exactly when
// `identities` is, otherwise distinct snapshot_ids in byte order, at most
// one per identity report (each list may be null; a key event log result has
// `identities` only, and a negotiation result has no `key_freshness`):
// returns the first mismatch, or null.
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
  if ('key_snapshots' in r) {
    if ((r.key_snapshots === null) !== (r.identities === null)) return 'key_snapshots is not null exactly when identities is';
    if (r.key_snapshots !== null) {
      if (!Array.isArray(r.key_snapshots)) return 'key_snapshots is neither null nor an array';
      if (!isSnapshotList(r.key_snapshots)) return 'key_snapshots does not hold distinct snapshot_ids in byte order';
      if (r.key_snapshots.length > r.identities.length) return 'key_snapshots has more entries than identities';
    }
  }
  return null;
};

const index = JSON.parse(readFileSync(join(vecDir, 'index.json'), 'utf8'));
// Every category must be present and non-empty, as the Go vector tests
// require: a missing or misspelled key must fail the gate, not skip it.
for (const cat of ['canonical', 'agreement', 'negotiation', 'keys', 'request', 'snapshots']) {
  if (!Array.isArray(index[cat]) || index[cat].length === 0) {
    console.error(`FAIL index: no ${cat} vectors in index.json`);
    process.exit(1);
  }
}

let failures = 0;
let total = 0;
const fail = (id, msg) => { failures++; console.error(`FAIL ${id}: ${msg}`); };

// A new directory for the files that the checks below write.
const tmp = mkdtempSync(join(tmpdir(), 'warded-conformance-'));
process.on('exit', () => rmSync(tmp, { recursive: true, force: true }));

const descriptorOf = (id) => JSON.parse(readFileSync(join(vecDir, id, 'vector.json'), 'utf8'));
const parsed = (bytes) => { try { return JSON.parse(Buffer.from(bytes).toString('utf8')); } catch { return undefined; } };

// The supplied key history of a vector (RFC-0002 §6.6; testvectors/README.md,
// "Supplied key history"), as the options that give its files to a CLI, in
// order. A descriptor that expects a usage error has the category `usage`, a
// history, and no expected result.
const historyOf = (v) => {
  const h = v.key_history;
  const ok = isObj(h) && sameKeys(h, ['logs', 'snapshots']) && Array.isArray(h.logs) && Array.isArray(h.snapshots);
  return ok && h.logs.length + h.snapshots.length > 0 ? h : null;
};
const historyArgs = (id, v) => {
  const usage = v.expected_usage_error === true;
  if (('expected_usage_error' in v) !== usage || (v.category === 'usage') !== usage || ('expected' in v) === usage) {
    fail(id, 'descriptor: expected_usage_error true, category usage and no expected go together');
  }
  if (!('key_history' in v)) {
    if (usage) fail(id, 'descriptor: a usage error without a key_history');
    return [];
  }
  const h = historyOf(v);
  if (h === null) {
    fail(id, 'descriptor: key_history');
    return [];
  }
  const args = [];
  for (const [kind, option, files] of [['log', '--key-events', h.logs], ['snapshot', '--key-snapshot', h.snapshots]]) {
    files.forEach((f, i) => {
      if (f !== `${kind}-${i + 1}.json` || !existsSync(join(vecDir, id, f))) fail(id, `descriptor: key_history file ${f}`);
      args.push(option, join(vecDir, id, String(f)));
    });
  }
  return args;
};
// A usage error (RFC-0004 §8.1): exit 64 and nothing on stdout, on both CLIs.
const checkUsageError = (id, args) => {
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl(args);
    if (r.code !== 64 || r.out.length !== 0) fail(id, `${name}: exit ${r.code} with ${r.out.length} bytes on stdout, want a usage error (exit 64, no output)`);
  }
};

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
  const args = ['verify', '--at', v.verification_time, ...historyArgs(id, v), join(dir, 'bundle.json')];
  if (v.expected_usage_error === true) { checkUsageError(id, args); continue; }
  const results = {};
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl(args);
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
  'candidates', 'conflicts', 'key_revocation', 'identities', 'key_basis', 'key_snapshots',
  'conflict_check', 'time',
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
  const args = ['verify-negotiation', '--at', v.verification_time, ...historyArgs(id, v), join(dir, 'negotiation.json')];
  if (v.expected_usage_error === true) { checkUsageError(id, args); continue; }
  if (!sameKeys(v.expected, NEG_FIELDS)) fail(id, 'descriptor: expected key set is not the RFC-0005 §11.3 key set');
  const descriptorShape = nestedShapeError(v.expected);
  if (descriptorShape !== null) fail(id, `descriptor: ${descriptorShape}`);
  const results = {};
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl(args);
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
// summary, when set, exactly `verdict`, `error`, `version_id`, `window` and
// `key_snapshots`, the last one `null` exactly when the embedded run did not
// take place (`verdict` null) or halted (RFC-0004 B1 or A7.1), otherwise
// distinct snapshot_ids in byte order;
// every `identities`, `key_basis` and `key_freshness` element has the keys
// of RFC-0002 §7.5.
const REQ_FIELDS = [
  'verdict', 'error', 'request_id', 'owner', 'agent', 'server', 'action', 'resource', 'resources',
  'args', 'authority', 'delegation_revocation', 'key_revocation', 'identities', 'key_basis', 'key_freshness',
  'key_snapshots', 'agreement',
];
const REQ_AUTHORITY_FIELDS = ['chain', 'status_times'];
const AGREEMENT_SUMMARY_FIELDS = ['verdict', 'error', 'version_id', 'window', 'key_snapshots'];
const HALT_CODES = ['E_UNSUPPORTED_SPEC', 'E_LINEAGE_MISSING'];
const requestShapeError = (r) => {
  const keys = keyReportShapeError(r);
  if (keys !== null) return keys;
  if (r.authority !== null && (!isObj(r.authority) || !sameKeys(r.authority, REQ_AUTHORITY_FIELDS))) {
    return 'authority key set is not the RFC-0007 §9.2 key set';
  }
  if (r.agreement !== null && (!isObj(r.agreement) || !sameKeys(r.agreement, AGREEMENT_SUMMARY_FIELDS))) {
    return 'agreement summary key set is not the RFC-0007 §9.2 key set';
  }
  if (r.agreement !== null) {
    const { verdict, error, key_snapshots: list } = r.agreement;
    if ((list === null) !== (verdict === null || HALT_CODES.includes(error))) {
      return 'agreement.key_snapshots is not null exactly when the embedded run is absent or halted';
    }
    if (list !== null && !isSnapshotList(list)) return 'agreement.key_snapshots does not hold distinct snapshot_ids in byte order';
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
  const input = [...historyArgs(id, v), join(dir, 'request-bundle.json')];
  if (v.expected_usage_error === true) {
    checkUsageError(id, ['verify-request', '--at', v.verification_time, ...input]);
    checkUsageError(`${id} (--owner, --server)`, ['verify-request', '--at', v.verification_time, '--owner', ALICE, '--server', SERVER_G, ...input]);
    continue;
  }
  if (!isObj(v.expected) || !sameKeys(v.expected, REQ_FIELDS)) fail(id, 'descriptor: expected key set is not the RFC-0007 §9.2 key set');
  const descriptorShape = isObj(v.expected) ? requestShapeError(v.expected) : null;
  if (descriptorShape !== null) fail(id, `descriptor: ${descriptorShape}`);
  const code = EXIT[v.expected.verdict];
  checkRequestRun(id, ['--at', v.verification_time, ...input], v.expected, code, [NOT_COMPARED('owner'), NOT_COMPARED('server')]);
  const owner = v.expected.owner ?? ALICE;
  const server = v.expected.server ?? SERVER_G;
  checkRequestRun(`${id} (--owner, --server)`, ['--at', v.verification_time, '--owner', owner, '--server', server, ...input], v.expected, code, [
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
  const withResult = index.request.filter((id) => descriptorOf(id).expected_usage_error !== true);
  const expectedOf = (id) => descriptorOf(id).expected;
  const firstWhere = (pred) => withResult.find((id) => pred(expectedOf(id)));
  const ids = [...new Set([
    ...withResult.filter((id) => expectedOf(id).verdict === 'VALID'),
    firstWhere((e) => e.verdict === 'INDETERMINATE' && e.owner !== null),
    firstWhere((e) => e.verdict === 'INDETERMINATE' && e.owner === null && e.server !== null),
    firstWhere((e) => e.verdict === 'INVALID'),
  ].filter((x) => x !== undefined))];
  if (!withResult.some((id) => expectedOf(id).verdict === 'INDETERMINATE' && expectedOf(id).owner !== null)) {
    total++;
    fail('verify-request', 'no INDETERMINATE request vector that names an owner');
  }
  for (const id of ids) {
    const dir = join(vecDir, id);
    const v = JSON.parse(readFileSync(join(dir, 'vector.json'), 'utf8'));
    const input = [...historyArgs(id, v), join(dir, 'request-bundle.json')];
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
        ['--at', v.verification_time, '--owner', owner, '--server', server, ...input], v.expected, code, [label('owner', owner), label('server', server)]);
    }
  }
}

// RFC-0002 §8.1 and §8.2: a snapshots/ vector names its entry point, `keys
// check-snapshot` or `keys snapshot`. Neither takes a verification time nor
// reads a `spec` value. For `keys snapshot` the descriptor gives --identity,
// --anchor and --base; the bytes that --out receives must be those of
// expected-snapshot.json, and nothing is written on an error.
const CHECK_FIELDS = ['verdict', 'error', 'snapshot_id'];
const MADE_FIELDS = ['error', 'snapshot_id', 'sequence'];
const SNAPSHOT_DESCRIPTOR_FIELDS = ['id', 'description', 'category', 'invariants', 'entry', 'expected'];
const resultWithoutDetail = (out) => {
  const got = parsed(out);
  return isObj(got) ? withoutDetail(got) : undefined;
};
// Runs `keys snapshot` with --out on one CLI: the exit code, the result
// (undefined if it is not a JSON object) and the bytes written (null if the
// file does not exist).
const makeSnapshot = (impl, log, identity, { anchor = null, base = null } = {}) => {
  const out = join(tmp, 'made-snapshot.json');
  rmSync(out, { force: true });
  const r = impl(['keys', 'snapshot', '--identity', identity, ...(anchor === null ? [] : ['--anchor', anchor]),
    ...(base === null ? [] : ['--base', base]), '--out', out, log]);
  return { code: r.code, result: resultWithoutDetail(r.out), bytes: existsSync(out) ? readFileSync(out) : null };
};
for (const id of index.snapshots) {
  total++;
  const dir = join(vecDir, id);
  const v = descriptorOf(id);
  const makes = v.entry === 'snapshot';
  const fields = makes ? MADE_FIELDS : CHECK_FIELDS;
  if (!makes && v.entry !== 'check-snapshot') { fail(id, `descriptor: entry ${v.entry}`); continue; }
  if (!sameKeys(v, makes ? [...SNAPSHOT_DESCRIPTOR_FIELDS, 'identity', 'anchor', 'base', 'expected_snapshot'] : SNAPSHOT_DESCRIPTOR_FIELDS)) {
    fail(id, `descriptor: key set ${Object.keys(v)}`);
  }
  if (!isObj(v.expected) || !sameKeys(v.expected, fields)) { fail(id, `descriptor: expected key set is not the RFC-0002 ${makes ? '§8.2' : '§8.1'} result key set`); continue; }
  const success = v.expected.error === null;
  const wantFile = join(dir, 'expected-snapshot.json');
  if (makes && (v.expected_snapshot !== (success ? 'expected-snapshot.json' : null) || existsSync(wantFile) !== success)) {
    fail(id, 'descriptor: expected_snapshot is "expected-snapshot.json" exactly when error is null');
    continue;
  }
  const check = (name, what, r, want, wantCode) => {
    if (r.code !== wantCode) fail(id, `${name}: ${what}: exit ${r.code}, want ${wantCode}`);
    if (canon(r.result) !== canon(want)) fail(id, `${name}: ${what}: ${JSON.stringify(r.result)}, want ${JSON.stringify(want)}`);
  };
  const plain = (impl, args) => { const r = impl(args); return { code: r.code, result: resultWithoutDetail(r.out) }; };
  for (const [name, impl] of Object.entries(impls)) {
    if (!makes) {
      check(name, 'keys check-snapshot', plain(impl, ['keys', 'check-snapshot', join(dir, 'key-snapshot.json')]), v.expected, EXIT[v.expected.verdict]);
      continue;
    }
    const log = join(dir, 'key-event-log.json');
    const base = v.base === null ? null : join(dir, v.base);
    const r = makeSnapshot(impl, log, v.identity, { anchor: v.anchor, base });
    check(name, 'keys snapshot', r, v.expected, success ? 0 : 1);
    if (!success) {
      if (r.bytes !== null) fail(id, `${name}: keys snapshot writes a file on an error`);
      continue;
    }
    if (r.bytes === null || !r.bytes.equals(readFileSync(wantFile))) fail(id, `${name}: keys snapshot: the bytes of the key snapshot differ`);
    // The snapshot is one: `keys check-snapshot` accepts it, and --check
    // finds that the log gives it again.
    const snapshotID = v.expected.snapshot_id;
    check(name, 'keys check-snapshot on expected-snapshot.json', plain(impl, ['keys', 'check-snapshot', wantFile]),
      { verdict: 'VALID', error: null, snapshot_id: snapshotID }, 0);
    check(name, 'keys snapshot --check', plain(impl, ['keys', 'snapshot', '--identity', v.identity, ...(v.anchor === null ? [] : ['--anchor', v.anchor]),
      ...(base === null ? [] : ['--base', base]), '--check', wantFile, log]), v.expected, 0);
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
const reqSampleId = index.request.find((id) => descriptorOf(id).expected?.verdict === 'VALID');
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

// The supplied key history on the command line (testvectors/README.md,
// "Supplied key history"): --key-events and --key-snapshot, any number of
// times, in any position, on the three verification commands and no other;
// each with a value; `-` at most once over all the files of a command. The
// samples stay VALID with the history of an identity that they do not name.
// A usage error prints nothing on stdout.
const checkArgs = (args, want) => {
  total++;
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl(args);
    if (r.code !== want || (want === 64 && r.out.length !== 0)) {
      fail(`args ${JSON.stringify(args)}`, `${name}: exit ${r.code} with ${r.out.length} bytes on stdout, want exit ${want}${want === 64 ? ' and no output' : ''}`);
    }
  }
};
const vectorNamed = (category, name) => index[category].find((id) => id.slice(category.length + 1).replace(/^\d+-/, '') === name);
const absent = join(tmp, 'absent.json');
const onlyId = vectorNamed('agreement', 'kel-history-snapshot-only'); // key snapshot of alice-w's inception
const inlineId = vectorNamed('agreement', 'kel-history-log-equals-inline'); // log of alice-w's first two key events
const tipId = vectorNamed('snapshots', 'snapshot-tip'); // log of alice-w's life cycle, and its key snapshot
const rollingId = vectorNamed('snapshots', 'snapshot-rolling-overlap'); // key snapshot of its first two key events
if ([onlyId, inlineId, tipId, rollingId].includes(undefined)) {
  total++;
  fail('supplied key history', 'vectors kel-history-snapshot-only, kel-history-log-equals-inline, snapshot-tip and snapshot-rolling-overlap required');
} else {
  const LOG = join(vecDir, inlineId, 'log-1.json');
  const SNAP = join(vecDir, onlyId, 'snapshot-1.json');
  const verifyCommands = [[['verify', '--at', AT], sample], [['verify-negotiation', '--at', AT], negSample]];
  if (reqSample !== undefined) verifyCommands.push([['verify-request', '--at', reqAt], reqSample]);
  for (const [command, file] of verifyCommands) {
    for (const [args, want] of [
      [['--key-events', LOG, file], 0],
      [['--key-events=' + LOG, file], 0],
      [[file, '--key-events', LOG], 0],
      [['--key-snapshot', SNAP, file], 0],
      [[file, '--key-snapshot=' + SNAP], 0],
      [['--key-events', LOG, '--key-snapshot', SNAP, file, '--key-events=' + LOG], 0],
      [['--key-events', LOG], 64],
      [[file, '--key-events'], 64],
      [[file, '--key-snapshot'], 64],
      [['--key-events', LOG, file, file], 64],
      [['--key-events=', file], 64],
      [['--key-snapshot', '', file], 64],
      [['--key-events', absent, file], 64],
      [['--key-snapshot', absent, file], 64],
      [['--key-events', '--key-snapshot', SNAP, file], 64],
      [['-key-events', LOG, file], 64],
      [['--Key-events', LOG, file], 64],
      [['--key-event', LOG, file], 64],
      [['--key-events-x', LOG, file], 64],
      [['--key-snapshots', SNAP, file], 64],
      [['--key-history', LOG, file], 64],
      [['--key-events', '-', '-'], 64],
      [['--key-events', '-', '--key-snapshot', '-', file], 64],
      // H2, H3: each file must be what its option says, and no two key
      // snapshots have one identity.
      [['--key-events', SNAP, file], 64],
      [['--key-snapshot', LOG, file], 64],
      [['--key-snapshot', SNAP, '--key-snapshot', SNAP, file], 64],
    ]) checkArgs([...command, ...args], want);
  }
  checkArgs(['keys', '--key-events', LOG, keysSample], 64);
  checkArgs(['keys', '--key-snapshot', SNAP, keysSample], 64);
  checkArgs(['canonicalize', '--key-events', LOG, sample], 64);

  // `keys snapshot`: exactly one log; --identity once, a did:warded;
  // --anchor (a hashref), --base, --out and --check at most once. `keys
  // check-snapshot`: exactly one file and no option.
  const X = descriptorOf(tipId).identity;
  const A = descriptorOf(rollingId).expected.snapshot_id; // a hashref that is no event_id
  const INCEPTION = 'sha256:' + X.slice('did:warded:'.length); // RFC-0002 §2.2
  const life = join(vecDir, tipId, 'key-event-log.json');
  const whole = join(vecDir, tipId, 'expected-snapshot.json');
  const base = join(vecDir, rollingId, 'base-snapshot.json');
  const wholeResult = descriptorOf(tipId).expected;
  for (const [args, want] of [
    [['--identity', X, life], 0],
    [['--identity=' + X, life], 0],
    [[life, '--identity', X], 0],
    [['--identity', X, '--anchor', INCEPTION, life], 0],
    [['--base', base, life, '--anchor=' + INCEPTION, '--identity', X], 0],
    [['--identity', X, '--check', whole, life], 0],
    [['--identity', X, '--check=' + base, life], 1],
    [['--identity', X, '--check', life, life], 1],
    [['--identity', X, '--anchor', A, life], 1],
    [[], 64],
    [[life], 64],
    [['--identity', X], 64],
    [['--identity', X, life, life], 64],
    [[life, '--identity'], 64],
    [['--identity', ALICE, life], 64],
    [['--identity', X.toUpperCase(), life], 64],
    [['--identity', X.slice(0, -1), life], 64],
    [['--identity=', life], 64],
    [['--identity', X, '--identity', X, life], 64],
    [['--identity', X, '--anchor', INCEPTION.slice('sha256:'.length), life], 64],
    [['--identity', X, '--anchor', INCEPTION.toUpperCase(), life], 64],
    [['--identity', X, '--anchor=', life], 64],
    [['--identity', X, '--anchor', INCEPTION, '--anchor', INCEPTION, life], 64],
    [['--identity', X, '--base', base, '--base', base, life], 64],
    [['--identity', X, '--check', whole, '--check', whole, life], 64],
    [['--identity', X, '--base', absent, life], 64],
    [['--identity', X, '--check', absent, life], 64],
    [['--identity', X, absent], 64],
    [['--identity', X, '--out', '-', life], 64],
    [['--identity', X, '--out=', life], 64],
    [['--identity', X, '--out', join(tmp, 'absent', 'out.json'), life], 64],
    [['--identity', X, '--base', '-', '-'], 64],
    [['--identity', X, '--at', AT, life], 64],
    [['--identity', X, '--key-events', life, life], 64],
    [['--identity', X, '-x', life], 64],
  ]) checkArgs(['keys', 'snapshot', ...args], want);
  for (const [args, want] of [
    [[whole], 0],
    [[life], 1],
    [[], 64],
    [[whole, whole], 64],
    [[absent], 64],
    [['--identity', X, whole], 64],
    [['--at', AT, whole], 64],
    [['-x', whole], 64],
  ]) checkArgs(['keys', 'check-snapshot', ...args], want);

  // --out and --check: a snapshot is extended in place (one file as --base
  // and --out); the file keeps its content, and none is created, when the
  // command does not exit 0; a temporary file that an interrupted run left
  // behind changes nothing; and the result printed does not depend on
  // either option.
  for (const [name, impl] of Object.entries(impls)) {
    total++;
    const id = 'keys snapshot --out';
    const own = join(tmp, `${name}-own-snapshot.json`);
    copyFileSync(base, own);
    const bad = join(tmp, 'not-a-log.json');
    writeFileSync(bad, 'x');
    const run1 = impl(['keys', 'snapshot', '--identity', X, '--base', own, '--out', own, bad]);
    if (run1.code !== 1 || !readFileSync(own).equals(readFileSync(base))) fail(id, `${name}: exit ${run1.code} on a log that is not JSON, or the file is changed`);
    const run2 = impl(['keys', 'snapshot', '--identity', X, '--base', own, '--out', own, '--check', base, life]);
    if (run2.code !== 1 || !readFileSync(own).equals(readFileSync(base))) fail(id, `${name}: exit ${run2.code} when --check differs, or the file is changed`);
    if (canon(resultWithoutDetail(run2.out)) !== canon(wholeResult)) fail(id, `${name}: another result when --check differs`);
    const run3 = impl(['keys', 'snapshot', '--identity', X, '--base', own, '--out', own, '--check', whole, life]);
    if (run3.code !== 0 || !readFileSync(own).equals(readFileSync(whole))) fail(id, `${name}: exit ${run3.code}, or the snapshot is not extended in place`);
    if (canon(resultWithoutDetail(run3.out)) !== canon(wholeResult)) fail(id, `${name}: another result with --out`);
    const none = join(tmp, `${name}-none.json`);
    const run4 = impl(['keys', 'snapshot', '--identity', X, '--out', none, '--check', base, life]);
    if (run4.code !== 1 || existsSync(none)) fail(id, `${name}: exit ${run4.code}, or a file is created when --check differs`);
    const left = `${own}.tmp`;
    writeFileSync(left, 'x');
    copyFileSync(base, own);
    const run5 = impl(['keys', 'snapshot', '--identity', X, '--base', own, '--out', own, life]);
    if (run5.code !== 0 || !readFileSync(own).equals(readFileSync(whole))) fail(id, `${name}: exit ${run5.code}, or the snapshot is not extended beside a leftover ${left}`);
    const beside = readdirSync(tmp).filter((f) => f.startsWith(`${name}-own-snapshot.json`));
    if (beside.length !== 2 || readFileSync(left, 'utf8') !== 'x') fail(id, `${name}: --out leaves ${beside.join(', ')}, or changes a file that is not its own`);
  }
}

// Cross-mode inputs: an agreement bundle given to verify-negotiation and a
// negotiation bundle or a key event log given to verify all fail B2, and an
// agreement bundle given to keys fails L1 (E_SCHEMA, exit 1); a request
// bundle fails B2 of verify and verify-negotiation and L1 of keys, and an
// agreement bundle, a negotiation bundle or a key event log given to
// verify-request fails QB1 or QB2 (E_SCHEMA, exit 1); a key snapshot fails
// B2, QB2 and L1 of these commands, and each of the other inputs fails S1 of
// keys check-snapshot (E_SCHEMA, exit 1); the two tools print the same
// result.
const crossMode = [['verify-negotiation', sample], ['verify', negSample], ['verify', keysSample], ['keys', sample]];
if (reqSample !== undefined) {
  crossMode.push(['verify', reqSample], ['verify-negotiation', reqSample], ['keys', reqSample]);
  crossMode.push(['verify-request', sample], ['verify-request', negSample], ['verify-request', keysSample]);
}
if (tipId !== undefined) {
  const snapSample = join(vecDir, tipId, 'expected-snapshot.json');
  crossMode.push(['verify', snapSample], ['verify-negotiation', snapSample], ['verify-request', snapSample], ['keys', snapSample]);
  crossMode.push(['keys check-snapshot', sample], ['keys check-snapshot', negSample], ['keys check-snapshot', keysSample]);
  if (reqSample !== undefined) crossMode.push(['keys check-snapshot', reqSample]);
}
for (const [command, file] of crossMode) {
  total++;
  const outs = {};
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl(command.startsWith('keys') ? [...command.split(' '), file] : [command, '--at', AT, file]);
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
  if (inlineId !== undefined && onlyId !== undefined && tipId !== undefined) {
    // Bundles that are VALID with their history only, a log and a snapshot.
    for (const [vid, option, file] of [[inlineId, '--key-events', 'log-1.json'], [onlyId, '--key-snapshot', 'snapshot-1.json']]) {
      const s = spawnSync('sh', ['-c', `(sleep 0.3; cat ${shellQuote(join(vecDir, vid, file))}) | ${cmd} verify --at ${descriptorOf(vid).verification_time} ${option} - ${shellQuote(join(vecDir, vid, 'bundle.json'))}`]);
      if (s.status !== 0) fail(`stdin-pipe verify ${option}`, `${name}: exit ${s.status}, want 0`);
    }
    for (const [command, file] of [[`keys snapshot --identity ${descriptorOf(tipId).identity}`, 'key-event-log.json'], ['keys check-snapshot', 'expected-snapshot.json']]) {
      const s = spawnSync('sh', ['-c', `(sleep 0.3; cat ${shellQuote(join(vecDir, tipId, file))}) | ${cmd} ${command} -`]);
      if (s.status !== 0) fail(`stdin-pipe ${command}`, `${name}: exit ${s.status}, want 0`);
    }
  }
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
      const want = { verdict: 'VALID', error: null, version_id: bv.expected.agreement?.version_id, window: 'WITHIN_VALIDITY', key_snapshots: [] };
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

// Properties of a supplied key history (RFC-0002 §5.12, §6.6, §8.2), on
// inputs built from the vectors as testvectors/README.md says ("Required
// coverage for M6 key snapshots", "Properties"). Each CLI must give the
// expected result, or that of the Go CLI on the inlined form, so the two are
// compared with each other as well.
const props = { inline: 0, inlineUsage: 0, cuts: 0, rolling: 0, orders: 0 };
const KINDS = {
  agreement: { command: 'verify', file: 'bundle.json', embedded: () => [] },
  negotiation: { command: 'verify-negotiation', file: 'negotiation.json', embedded: (b) => (Array.isArray(b.agreements) ? b.agreements.filter(isObj) : []) },
  request: { command: 'verify-request', file: 'request-bundle.json', embedded: (b) => (isObj(b.agreement) ? [b.agreement] : []) },
};
const tmpFile = (name, value) => {
  const path = join(tmp, name);
  writeFileSync(path, Buffer.isBuffer(value) ? value : JSON.stringify(value));
  return path;
};
const logOf = (events) => ({ type: 'warded.key-event-log', key_events: events });
const viewOf = (out) => {
  const got = resultWithoutDetail(out);
  return got === undefined ? null : negView(got);
};
// For well-formed input canon is warded-jcs-v1, so these are the event_id of
// a payload (RFC-0002 §5.5) and the identity that a key event belongs to.
const eventID = (payload) => 'sha256:' + sha256hex(Buffer.from('warded/v1/key-event-id\0' + canon(payload), 'utf8'));
const identityOf = (payload) => payload.identity ?? 'did:warded:' + eventID(payload).slice('sha256:'.length);
// The distinct key events of some bundles, in order of appearance; null when
// a key_events member is no array, or when two copies of one event differ.
const distinctEvents = (bundles) => {
  const seen = new Map();
  for (const b of bundles) {
    if (!('key_events' in b)) continue;
    if (!Array.isArray(b.key_events)) return null;
    for (const e of b.key_events) {
      const text = canon(e);
      const key = isObj(e) && 'payload' in e ? `payload ${canon(e.payload)}` : `element ${text}`;
      if (!seen.has(key)) seen.set(key, { e, text });
      else if (seen.get(key).text !== text) return null;
    }
  }
  return [...seen.values()].map((x) => x.e);
};
const checkProperty = (id, command, at, args, want) => {
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl([command, '--at', at, ...args]);
    const got = viewOf(r.out);
    if (r.code !== EXIT[want.verdict] || canon(got) !== canon(want)) {
      fail(id, `${name}: exit ${r.code}, ${JSON.stringify(got)?.slice(0, 400)}, want ${JSON.stringify(want).slice(0, 400)}`);
    }
  }
};
// The result r, when the only supplied key snapshot is the one with
// snapshot_id sid, of the identity x: listed in each result object that has
// a report of x (RFC-0002 §7.5). `inner` is the `identities` of the run of
// the agreement embedded in a request, which its summary does not show.
const withSnapshot = (r, x, sid, inner) => {
  const listOf = (identities) => (identities === null ? null : identities.some((i) => i.identity === x) ? [sid] : []);
  const list = (o) => ({ ...o, key_snapshots: listOf(o.identities) });
  const out = list(r);
  if (isObj(out.agreement)) out.agreement = { ...out.agreement, key_snapshots: listOf(inner) };
  if (Array.isArray(out.candidates)) out.candidates = out.candidates.map((c) => (c.result === null ? c : { ...c, result: list(c.result) }));
  return out;
};
const malformedCodes = new Set(index.canonical.map((id) => descriptorOf(id).expected_error).filter((e) => e !== null));
for (const [kind, { command, file, embedded }] of Object.entries(KINDS)) {
  for (const id of index[kind]) {
    const v = descriptorOf(id);
    // A descriptor without a result was reported above.
    if ('key_history' in v || !isObj(v.expected) || malformedCodes.has(v.expected.error)) continue;
    const input = parsed(readFileSync(join(vecDir, id, file)));
    if (!isObj(input)) continue;
    const bundles = [input, ...embedded(input)];
    const events = distinctEvents(bundles);
    if (events === null || events.length === 0 || events.length > 256) continue;

    // E1: the key events as the key_events of every bundle, then in none and
    // supplied as two logs, the second half first.
    const inlined = kind === 'agreement' && events.length === input.key_events.length;
    let want = v.expected;
    if (!inlined) {
      for (const b of bundles) b.key_events = events;
      const text = JSON.stringify(input);
      if (Buffer.byteLength(text) > 1 << 20) continue; // over the size limit of an input (RFC-0006 §2.1)
      want = viewOf(impls.go([command, '--at', v.verification_time, tmpFile('inlined.json', Buffer.from(text))]).out);
      if (want === null) { fail(id, 'E1: go: no result for the inlined form'); continue; }
      checkProperty(`${id} (E1, inlined)`, command, v.verification_time, [join(tmp, 'inlined.json')], want);
    }
    // The identities that the run of an embedded agreement judges, from its
    // standalone result: null without an agreement summary, or if it halted.
    let inner = null;
    if (kind === 'request' && isObj(want.agreement) && isObj(input.agreement)) {
      const r = viewOf(impls.go(['verify', '--at', v.verification_time, tmpFile('embedded.json', { ...input.agreement, key_events: events })]).out);
      if (r === null) { fail(id, 'E2: go: no result for the embedded agreement'); continue; }
      inner = r.identities;
    }
    for (const b of bundles) delete b.key_events;
    const bare = tmpFile('bare.json', input);
    const all = tmpFile('all-events.json', logOf(events));
    const half = events.length >> 1;
    const logs = ['--key-events', tmpFile('second-half.json', logOf(events.slice(half))), '--key-events', tmpFile('first-half.json', logOf(events.slice(0, half)))];
    const alone = parsed(impls.go(['keys', all]).out);
    total++;
    if (alone?.verdict === 'INVALID') {
      props.inlineUsage++;
      checkUsageError(`${id} (E1)`, [command, '--at', v.verification_time, ...logs, bare]);
      continue;
    }
    props.inline++;
    checkProperty(`${id} (E1)`, command, v.verification_time, [...logs, bare], want);

    // E2: a key snapshot up to each event of each chain, with one log of the
    // events that it does not summarize and of those that carry seals.
    if (alone?.verdict !== 'VALID' || events.length > 32) continue;
    for (const { identity, sequence } of alone.identities) {
      for (let cut = 0; cut <= sequence; cut++) {
        total++;
        props.cuts++;
        const own = (e) => identityOf(e.payload) === identity;
        const anchor = eventID(events.find((e) => own(e) && e.payload.sequence === cut).payload);
        const made = makeSnapshot(impls.go, all, identity, { anchor });
        if (made.code !== 0 || made.bytes === null) { fail(`${id} (E2)`, `go: keys snapshot: exit ${made.code}`); continue; }
        const rest = events.filter((e) => !own(e) || e.payload.sequence > cut || 'seals' in e.payload);
        checkProperty(`${id} (E2, ${identity} up to ${cut})`, command, v.verification_time,
          ['--key-snapshot', tmpFile('snapshot.json', made.bytes), '--key-events', tmpFile('rest.json', logOf(rest)), bare],
          withSnapshot(want, identity, made.result.snapshot_id, inner));
      }
    }
  }
}
// Rolling: a key snapshot extended with the later key events of its identity
// has the bytes of the one made from the whole log.
for (const id of index.keys) {
  const v = descriptorOf(id);
  if (v.expected.verdict !== 'VALID') continue;
  const log = join(vecDir, id, 'key-event-log.json');
  const events = parsed(readFileSync(log)).key_events;
  for (const { identity, sequence } of v.expected.identities) {
    const own = events.filter((e) => identityOf(e.payload) === identity);
    const whole = Object.fromEntries(Object.entries(impls).map(([name, impl]) => [name, makeSnapshot(impl, log, identity).bytes]));
    if (whole.go === null || whole.ts === null || !whole.go.equals(whole.ts)) fail(`${id} (rolling)`, `go/ts disagree on the key snapshot of ${identity}`);
    for (let cut = 0; cut <= sequence; cut++) {
      total++;
      props.rolling++;
      const anchor = eventID(own.find((e) => e.payload.sequence === cut).payload);
      const rest = tmpFile('rest.json', logOf(own.filter((e) => e.payload.sequence > cut)));
      for (const [name, impl] of Object.entries(impls)) {
        const first = makeSnapshot(impl, log, identity, { anchor });
        const second = first.bytes === null ? first : makeSnapshot(impl, rest, identity, { base: tmpFile('base.json', first.bytes) });
        if (second.code !== 0 || second.bytes === null || whole.go === null || !second.bytes.equals(whole.go)) {
          fail(`${id} (rolling, ${identity} from ${cut})`, `${name}: exit ${second.code}, or other bytes than from the whole log`);
        }
      }
    }
  }
}
// Order: the logs in reverse order, which may change the code of an INVALID
// result only, then the key snapshots, which changes nothing.
for (const [kind, { command, file }] of Object.entries(KINDS)) {
  for (const id of index[kind]) {
    const v = descriptorOf(id);
    const h = historyOf(v);
    if (h === null) continue; // no history, or a malformed one, reported above
    const { logs, snapshots } = h;
    for (const [what, given, ls, ss] of [['logs', logs, logs.toReversed(), snapshots], ['key snapshots', snapshots, logs, snapshots.toReversed()]]) {
      if (given.length < 2) continue;
      total++;
      props.orders++;
      const label = `${id} (order of the ${what})`;
      const args = [...ls.flatMap((f) => ['--key-events', join(vecDir, id, f)]), ...ss.flatMap((f) => ['--key-snapshot', join(vecDir, id, f)]), join(vecDir, id, file)];
      if (v.expected_usage_error === true) {
        checkUsageError(label, [command, '--at', v.verification_time, ...args]);
      } else if (what === 'key snapshots' || v.expected.verdict !== 'INVALID') {
        checkProperty(label, command, v.verification_time, args, v.expected);
      } else {
        for (const [name, impl] of Object.entries(impls)) {
          const got = viewOf(impl([command, '--at', v.verification_time, ...args]).out);
          if (got?.verdict !== 'INVALID') fail(label, `${name}: ${got?.verdict}, want INVALID`);
        }
      }
    }
  }
}
for (const [name, n] of Object.entries(props)) {
  if (n === 0) { total++; fail('supplied key history', `no input for the property check ${name}`); }
}

console.log(`conformance: ${total} cases (canonical ${index.canonical.length}, agreement ${index.agreement.length}, negotiation ${index.negotiation.length}, keys ${index.keys.length}, request ${index.request.length}, snapshots ${index.snapshots.length}, continuity ${fixtures.size} fixtures named by ${fixtureRefs} vectors; supplied key history: E1 ${props.inline} inputs and ${props.inlineUsage} usage errors, E2 ${props.cuts} cuts, rolling ${props.rolling}, order ${props.orders}), ${failures} failures (go and ts)`);
process.exit(failures === 0 ? 0 : 1);
