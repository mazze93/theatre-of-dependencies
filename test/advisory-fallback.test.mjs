// Advisory fallback: OSV.dev first, the npm registry when OSV.dev is out of
// reach, and a loud stop when nothing answers. Every network call here goes
// through an injected fetch, so these tests never touch the network.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { satisfies, rangeToEvents, fixedFor } from '../src/semver.mjs';
import { AdvisoryChain, AdvisoryOutage, HttpError, isUnreachable, reasonOf } from '../src/advisory-source.mjs';
import { OSV } from '../src/osv.mjs';
import { NpmAdvisory, toOsvRecord, packumentPath } from '../src/npm-advisory.mjs';
import { gatherFood } from '../src/feed.mjs';

const BIN = fileURLToPath(new URL('../bin/theatre.mjs', import.meta.url));
const LOCK = fileURLToPath(new URL('../fixtures/vulnerable-shop/lockfile.fixture.json', import.meta.url));

// ── fakes ────────────────────────────────────────────────────────────────────

const dnsFailure = () => Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } });
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

// Routes by URL prefix; records every URL it was asked for.
function fakeFetch(routes) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push(String(url));
    for (const [prefix, handler] of routes) if (String(url).startsWith(prefix)) return handler(url, init);
    throw new Error(`unexpected fetch ${url}`);
  };
  fn.calls = calls;
  return fn;
}

const OSV_API = 'https://api.osv.dev/';
const BULK = 'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk';
const PACKUMENT = 'https://registry.npmjs.org/';

const BULK_REPLY = {
  qs: [{ id: 1, url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', title: 'qs prototype pollution',
    severity: 'high', vulnerable_versions: '>=6.7.0 <6.7.3', cvss: { score: 7.5, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' } }],
  lodash: [{ id: 2, url: 'https://github.com/advisories/GHSA-dddd-eeee-ffff', title: 'lodash code injection',
    severity: 'critical', vulnerable_versions: '>=4.0.0 <=4.17.23', cvss: { score: 9.8, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } }],
};

const terrain = () => ({
  project: 'app',
  nodes: [
    { id: 0, name: 'app', version: '1.0.0', ecosystem: 'npm' },
    { id: 1, name: 'qs', version: '6.7.0', ecosystem: 'npm' },
    { id: 2, name: 'qs', version: '6.9.0', ecosystem: 'npm' },      // outside the range: must not be hit
    { id: 3, name: 'lodash', version: '4.17.15', ecosystem: 'npm' },
  ],
  edges: [[0, 1], [0, 2], [0, 3]],
});

function chainWith(fetchImpl, { withFallback = true, warnings = [] } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'theatre-cache-'));
  const osv = new OSV({ cacheDir: dir, fetchImpl });
  const sources = [{ name: 'osv', label: 'OSV.dev', client: osv }];
  if (withFallback) sources.push({ name: 'npm-registry', label: 'the npm registry', client: new NpmAdvisory({ fetchImpl }) });
  return { chain: new AdvisoryChain(sources, { warn: (m) => warnings.push(m) }), warnings, dir };
}

const npmRoutes = (extra = []) => [
  [BULK, () => json(BULK_REPLY)],
  [PACKUMENT, () => json({ versions: { '4.17.21': {}, '4.17.23': {}, '4.18.0-beta.1': {}, '4.18.0': {}, '4.18.1': {} } })],
  ...extra,
];

// ── npm range reading ────────────────────────────────────────────────────────

test('npm advisory ranges: membership, fix lines, and a refusal to guess', () => {
  assert.equal(satisfies('4.17.15', '<4.17.21'), true);
  assert.equal(satisfies('4.17.21', '<4.17.21'), false);
  assert.equal(satisfies('2.0.4', '>=1.0.0 <1.2.3 || >=2.0.0 <2.0.5'), true);
  assert.equal(satisfies('1.5.0', '>=1.0.0 <1.2.3 || >=2.0.0 <2.0.5'), false);
  assert.equal(satisfies('1.0.0', '>1.0.0'), false);
  assert.equal(satisfies('1.0.0', '= 1.0.0'), true);
  assert.equal(satisfies('9.9.9', '*'), true);
  assert.throws(() => satisfies('1.0.0', '^1.0.0'), /unsupported range syntax/);

  // "<X" is a fix at X.
  assert.equal(fixedFor('2.0.4', [{ type: 'SEMVER', events: rangeToEvents('>=1.0.0 <1.2.3 || >=2.0.0 <2.0.5') }]), '2.0.5');
  // "<=X" without published versions: no fix can be read.
  assert.equal(fixedFor('4.17.15', [{ type: 'SEMVER', events: rangeToEvents('>=4.0.0 <=4.17.23') }]), null);
  // With them: the lowest clean release above X, prereleases skipped.
  const pub = ['4.17.21', '4.17.23', '4.18.0-beta.1', '4.18.0', '4.18.1'];
  assert.equal(fixedFor('4.17.15', [{ type: 'SEMVER', events: rangeToEvents('>=4.0.0 <=4.17.23', pub) }]), '4.18.0');
  // Nothing clean above X yet: still no fix.
  assert.equal(fixedFor('4.17.15', [{ type: 'SEMVER', events: rangeToEvents('>=4.0.0 <=4.18.1', pub) }]), null);
});

test('a bulk advisory becomes an OSV-shaped record keyed by its GHSA id', () => {
  const rec = toOsvRecord('qs', BULK_REPLY.qs[0]);
  assert.equal(rec.id, 'GHSA-aaaa-bbbb-cccc');
  assert.deepEqual(rec.severity, [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }]);
  assert.equal(rec.database_specific.severity, 'HIGH');
  assert.deepEqual(rec.affected[0].ranges[0].events, [{ introduced: '6.7.0' }, { fixed: '6.7.3' }]);
  assert.equal(toOsvRecord('x', { id: 77, url: 'https://example.invalid/', vulnerable_versions: '<1.0.0' }).id, 'NPM-77');
});

// ── what counts as an outage ─────────────────────────────────────────────────

test('outage vs bug: only an unreachable source triggers the fallback', () => {
  assert.equal(isUnreachable(dnsFailure()), true);
  assert.equal(isUnreachable(Object.assign(new Error('x'), { name: 'TimeoutError' })), true);
  assert.equal(isUnreachable(new HttpError('OSV.dev', '/querybatch', 503)), true);
  assert.equal(isUnreachable(new HttpError('OSV.dev', '/querybatch', 429)), true);
  assert.equal(isUnreachable(new HttpError('OSV.dev', '/querybatch', 400)), false);
  assert.equal(isUnreachable(new HttpError('OSV.dev', '/querybatch', 404)), false);
  assert.equal(isUnreachable(new TypeError("Cannot read properties of undefined (reading 'vulns')")), false);
});

// ── the chain ────────────────────────────────────────────────────────────────

test('OSV.dev unreachable: the npm registry answers, and the report says it fell back', async () => {
  const fetchImpl = fakeFetch([[OSV_API, () => { throw dnsFailure(); }], ...npmRoutes()]);
  const { chain, warnings, dir } = chainWith(fetchImpl);
  try {
    const food = await gatherFood(terrain(), chain);
    assert.equal(chain.report.answered, 'npm-registry');
    assert.equal(chain.report.fellBack, true);
    assert.deepEqual(chain.report.attempts, [{ source: 'osv', label: 'OSV.dev', reason: 'ENOTFOUND' }]);
    assert.ok(warnings.some((w) => /OSV\.dev unreachable \(ENOTFOUND\) — falling back to the npm registry/.test(w)), warnings.join('\n'));

    const byNode = new Map(food.map((f) => [f.node, f]));
    assert.equal(byNode.get(1).fixed, '6.7.3');        // qs 6.7.0: inside the range
    assert.equal(byNode.has(2), false);                // qs 6.9.0: same name, outside the range
    assert.equal(byNode.get(3).fixed, '4.18.0');       // lodash "<=4.17.23": fix read from published versions
    assert.equal(byNode.get(3).advisories[0].label, 'CRITICAL');
    assert.ok(fetchImpl.calls.some((u) => u.startsWith(OSV_API)), 'OSV.dev was asked first');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('OSV.dev answers: the npm registry is never asked', async () => {
  const fetchImpl = fakeFetch([
    ['https://api.osv.dev/v1/querybatch', () => json({ results: [{ vulns: [] }, { vulns: [] }, { vulns: [] }] })],
    [BULK, () => { throw new Error('the fallback must not run'); }],
  ]);
  const { chain, warnings, dir } = chainWith(fetchImpl);
  try {
    const food = await gatherFood(terrain(), chain);
    assert.deepEqual(food, []);
    assert.equal(chain.report.answered, 'osv');
    assert.equal(chain.report.fellBack, false);
    assert.deepEqual(warnings, []);
    assert.ok(!fetchImpl.calls.some((u) => u.startsWith(PACKUMENT)));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('total outage: both sources unreachable stops the scan, naming each and why', async () => {
  const fetchImpl = fakeFetch([[OSV_API, () => { throw dnsFailure(); }], [BULK, () => json({}, 503)]]);
  const { chain, dir } = chainWith(fetchImpl);
  try {
    await assert.rejects(gatherFood(terrain(), chain), (e) => {
      assert.ok(e instanceof AdvisoryOutage);
      assert.deepEqual(e.attempts.map((a) => a.source), ['osv', 'npm-registry']);
      assert.match(e.message, /OSV\.dev: ENOTFOUND/);
      assert.match(e.message, /the npm registry: .*HTTP 503/);
      assert.match(e.message, /Nothing was scanned/);
      return true;
    });
    assert.equal(chain.report, null, 'no report claims an answer');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a bug is not an outage: an HTTP 400 from OSV.dev is thrown, not fallen back over', async () => {
  const fetchImpl = fakeFetch([[OSV_API, () => json({ error: 'bad request' }, 400)], ...npmRoutes()]);
  const { chain, dir } = chainWith(fetchImpl);
  try {
    await assert.rejects(gatherFood(terrain(), chain), (e) => e instanceof HttpError && e.status === 400);
    assert.ok(!fetchImpl.calls.some((u) => u.startsWith(BULK)), 'the fallback did not run');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a non-JSON 200 (captive portal, proxy page) counts as unreachable', async () => {
  const fetchImpl = fakeFetch([[OSV_API, () => new Response('<html>sign in to wifi</html>', { status: 200 })], ...npmRoutes()]);
  const { chain, dir } = chainWith(fetchImpl);
  try {
    await gatherFood(terrain(), chain);
    assert.equal(chain.report.fellBack, true);
    assert.match(chain.report.attempts[0].reason, /not JSON/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('without a fallback, an OSV.dev outage is still a loud stop', async () => {
  const fetchImpl = fakeFetch([[OSV_API, () => { throw dnsFailure(); }]]);
  const { chain, dir } = chainWith(fetchImpl, { withFallback: false });
  try {
    await assert.rejects(gatherFood(terrain(), chain), (e) => e instanceof AdvisoryOutage && e.attempts.length === 1);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the fallback names what it could not check: other ecosystems and unreadable ranges', async () => {
  const t = terrain();
  t.nodes.push({ id: 4, name: 'requests', version: '2.0.0', ecosystem: 'PyPI' });
  t.edges.push([0, 4]);
  const reply = { ...BULK_REPLY, qs: [...BULK_REPLY.qs, { id: 3, url: 'https://github.com/advisories/GHSA-gggg-hhhh-iiii',
    title: 'odd range', severity: 'low', vulnerable_versions: '^6.0.0' }] };
  const fetchImpl = fakeFetch([[OSV_API, () => { throw dnsFailure(); }], [BULK, () => json(reply)], ...npmRoutes().slice(1)]);
  const { chain, warnings, dir } = chainWith(fetchImpl);
  try {
    const food = await gatherFood(t, chain);
    assert.deepEqual(chain.report.uncovered, ['requests@2.0.0']);
    assert.equal(chain.report.unreadable.length, 2);   // both qs installs meet the odd range
    assert.ok(warnings.some((w) => /1 package outside the npm registry's reach went unchecked/.test(w)));
    assert.ok(warnings.some((w) => /not understood — kept on the record with no fix version/.test(w)));
    // Kept, not dropped: the odd advisory is on qs 6.9.0 with no fix version.
    const qs69 = food.find((f) => f.node === 2);
    assert.equal(qs69.advisories[0].id, 'GHSA-gggg-hhhh-iiii');
    assert.equal(qs69.fixed, null);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('published versions unreachable: the fix is unknown and the run says so', async () => {
  const fetchImpl = fakeFetch([[OSV_API, () => { throw dnsFailure(); }], [BULK, () => json(BULK_REPLY)],
    [PACKUMENT, () => { throw dnsFailure(); }]]);
  const { chain, warnings, dir } = chainWith(fetchImpl);
  try {
    const food = await gatherFood(terrain(), chain);
    assert.equal(food.find((f) => f.node === 3).fixed, null);
    assert.match(chain.report.unreadable.join('\n'), /lodash: published versions unreachable \(ENOTFOUND\), fix version unknown/);
    assert.ok(warnings.some((w) => /not understood|unknown/.test(w)));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ── the CLI, end to end, with fetch stubbed in the child process ────────────

function runCli(stub, args) {
  const dir = mkdtempSync(join(tmpdir(), 'theatre-cli-'));
  const preload = join(dir, 'stub-fetch.mjs');
  writeFileSync(preload, stub);
  const res = spawnSync(process.execPath, ['--import', preload, BIN, 'scan', LOCK, '--cache', join(dir, 'cache'), '--no-anim', ...args], { encoding: 'utf8' });
  rmSync(dir, { recursive: true, force: true });
  return res;
}

const STUB_HEAD = `
const dns = () => Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } });
const json = (b, s = 200) => new Response(JSON.stringify(b), { status: s });
`;

test('CLI: a fallback is visible in --json and on stderr, even under --json', () => {
  const stub = `${STUB_HEAD}
globalThis.fetch = async (url) => {
  url = String(url);
  if (url.startsWith('https://api.osv.dev/')) throw dns();
  if (url.includes('/security/advisories/bulk')) return json({ minimist: [{ id: 9, url: 'https://github.com/advisories/GHSA-xvch-5gv4-984h',
    title: 'Prototype Pollution in minimist', severity: 'critical', vulnerable_versions: '<0.2.4',
    cvss: { score: 9.8, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } }] });
  throw new Error('unexpected ' + url);
};`;
  const res = runCli(stub, ['--json']);
  assert.equal(res.status, 0, res.stderr);
  const out = JSON.parse(res.stdout);
  assert.equal(out.advisorySource.answered, 'npm-registry');
  assert.equal(out.advisorySource.fellBack, true);
  assert.equal(out.advisorySource.attempts[0].reason, 'ENOTFOUND');
  assert.ok(out.acts.some((a) => a.closes.some((c) => c.name === 'minimist' && c.fixed === '0.2.4')));
  assert.match(res.stderr, /OSV\.dev unreachable \(ENOTFOUND\) — falling back to the npm registry/);
});

test('CLI: the playbill prints which source answered', () => {
  const stub = `${STUB_HEAD}
globalThis.fetch = async (url) => {
  url = String(url);
  if (url.startsWith('https://api.osv.dev/')) throw dns();
  if (url.includes('/security/advisories/bulk')) return json({});
  throw new Error('unexpected ' + url);
};`;
  const res = runCli(stub, []);
  assert.equal(res.status, 0, res.stderr);
  const plain = res.stdout.replace(/\x1b\[[0-9;]*m/g, '');
  assert.match(plain, /THE SOURCE\s+the npm registry — fell back \(OSV\.dev unreachable: ENOTFOUND\)/);
  assert.match(plain, /the npm registry knows of no advisory affecting these versions/);
});

test('CLI: total outage exits 1 and names both sources', () => {
  const stub = `${STUB_HEAD}
globalThis.fetch = async () => { throw dns(); };`;
  const res = runCli(stub, ['--json']);
  assert.equal(res.status, 1);
  assert.equal(res.stdout, '', 'no result is printed when nothing answered');
  assert.match(res.stderr, /no advisory source could be reached — OSV\.dev: ENOTFOUND; the npm registry: ENOTFOUND/);
});

test('CLI: --no-fallback stops on an OSV.dev outage without asking the npm registry', () => {
  const stub = `${STUB_HEAD}
globalThis.fetch = async (url) => {
  if (String(url).startsWith('https://registry.npmjs.org/')) { process.stderr.write('NPM-CALLED'); }
  throw dns();
};`;
  const res = runCli(stub, ['--no-fallback']);
  assert.equal(res.status, 1);
  assert.doesNotMatch(res.stderr, /NPM-CALLED/);
  assert.match(res.stderr, /no advisory source could be reached — OSV\.dev: ENOTFOUND\./);
});

test('CLI: a CI gate fails when the fallback left packages unchecked', () => {
  const dir = mkdtempSync(join(tmpdir(), 'theatre-bom-'));
  const bom = join(dir, 'bom.json');
  writeFileSync(bom, JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5',
    metadata: { component: { name: 'mixed', version: '1.0.0', 'bom-ref': 'root' } },
    components: [{ 'bom-ref': 'a', name: 'left-pad', version: '1.3.0', purl: 'pkg:npm/left-pad@1.3.0' },
      { 'bom-ref': 'b', name: 'django', version: '2.2.0', purl: 'pkg:pypi/django@2.2.0' }],
    dependencies: [{ ref: 'root', dependsOn: ['a', 'b'] }] }));
  const stub = join(dir, 'stub.mjs');
  writeFileSync(stub, `${STUB_HEAD}
globalThis.fetch = async (url) => {
  url = String(url);
  if (url.startsWith('https://api.osv.dev/')) throw dns();
  if (url.includes('/security/advisories/bulk')) return json({});
  throw new Error('unexpected ' + url);
};`);
  const run = (extra) => spawnSync(process.execPath, ['--import', stub, BIN, 'scan', bom, '--cache', join(dir, 'cache'), '--no-anim', ...extra], { encoding: 'utf8' });
  const gated = run(['--gate', 'open']);
  const ungated = run([]);
  rmSync(dir, { recursive: true, force: true });
  assert.equal(gated.status, 3, gated.stderr);
  assert.match(gated.stderr, /gate: 1 package went unchecked while the npm registry answered/);
  assert.equal(ungated.status, 0, 'without a gate the scan still reports, with the warning');
  assert.match(ungated.stderr, /1 package outside the npm registry's reach went unchecked/);
});

test('packument path: a scoped name is escaped as npm does, and a malformed name stays in one segment', () => {
  assert.equal(packumentPath('lodash'), '/lodash');
  assert.equal(packumentPath('@babel/traverse'), '/@babel%2Ftraverse');
  // Extra slashes, a parent step, a query or a fragment from a hostile lockfile
  // must not change which registry endpoint is asked.
  for (const name of ['@a/b/c', 'x/../-/npm/v1/security/advisories/bulk', 'x?write=true', 'x#y']) {
    const path = packumentPath(name);
    assert.equal(path.indexOf('/', 1), -1, `${name} → ${path} has a second path segment`);
    assert.doesNotMatch(path, /[?#]/, `${name} → ${path} carries a query or fragment`);
  }
});

test('a timed-out source is recorded as "timeout", not as a DOMException number', async () => {
  // What AbortSignal.timeout() rejects with: a DOMException whose legacy code is 23.
  const timedOut = () => new DOMException('The operation was aborted due to timeout', 'TimeoutError');
  assert.equal(timedOut().code, 23);
  assert.equal(reasonOf(timedOut()), 'timeout');
  assert.equal(reasonOf(new DOMException('aborted', 'AbortError')), 'aborted');
  assert.equal(reasonOf(dnsFailure()), 'ENOTFOUND');
  const fetchImpl = fakeFetch([[OSV_API, () => { throw timedOut(); }], ...npmRoutes()]);
  const { chain, warnings, dir } = chainWith(fetchImpl);
  try {
    await gatherFood(terrain(), chain);
    assert.deepEqual(chain.report.attempts.map((a) => a.reason), ['timeout']);
    assert.ok(warnings.some((w) => w.includes('OSV.dev unreachable (timeout)')), warnings.join('\n'));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('packages named like Object.prototype keys are queried, not crashed on', async () => {
  let sent;
  const fetchImpl = fakeFetch([
    [BULK, (url, init) => {
      sent = JSON.parse(init.body);
      return json({ constructor: [{ id: 9, url: 'https://github.com/advisories/GHSA-gggg-hhhh-iiii', title: 't',
        severity: 'low', vulnerable_versions: '<1.0.1' }] });
    }],
  ]);
  const nodes = [
    { id: 1, name: 'constructor', version: '1.0.0', ecosystem: 'npm' },
    { id: 2, name: 'toString', version: '2.0.0', ecosystem: 'npm' },
    { id: 3, name: 'hasOwnProperty', version: '1.0.0', ecosystem: 'npm' },
  ];
  const result = await new NpmAdvisory({ fetchImpl, log: () => {} }).lookup(nodes);
  assert.deepEqual(sent, { constructor: ['1.0.0'], toString: ['2.0.0'], hasOwnProperty: ['1.0.0'] });
  assert.deepEqual(result.hits.get(1), [{ id: 'GHSA-gggg-hhhh-iiii' }]);
  assert.deepEqual(result.hits.get(2), []);   // reply has no toString key: the inherited method is not an advisory list
  assert.deepEqual(result.hits.get(3), []);
});
