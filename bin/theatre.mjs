#!/usr/bin/env node
// theatre — a slime mold reads your dependency graph and stages an upgrade ritual.

import { parseArgs } from 'node:util';
import { writeFileSync, readFileSync, mkdirSync } from 'node:fs';
import { resolve, relative, join, dirname } from 'node:path';
import { homedir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

import { loadTerrain } from '../src/graph.mjs';
import { OSV } from '../src/osv.mjs';
import { NpmAdvisory } from '../src/npm-advisory.mjs';
import { AdvisoryChain } from '../src/advisory-source.mjs';
import { gatherFood } from '../src/feed.mjs';
import { grow } from '../src/physarum.mjs';
import { stageRitual, scriptOf, STATES } from '../src/ritual.mjs';
import { performGrowth, playbill, scriptBlock, colorOn } from '../src/render-term.mjs';
import { stageData, renderStage } from '../src/stage.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const VERSION = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version;

const HELP = `
  theatre — a slime mold reads your dependency graph and stages an upgrade ritual

  usage
    theatre scan  [path]     read a lockfile or SBOM, grow the organism, print the playbill
    theatre stage [path]     the same, then write and open the animated stage (HTML)
    theatre demo             run both on the bundled vulnerable-shop fixture, offline

  path      a directory, package-lock.json (v2/v3), or CycloneDX JSON SBOM   (default: .)

  options
    --prod              ignore devDependencies
    --max-acts <n>      longest ritual to stage                               (default 7)
    --gate <state>      exit 3 if the ritual leaves the project at or below
                        this state: open | half                               (for CI)
    --json              machine-readable result on stdout, nothing else
    --write <file>      also write the script (bumps + overrides) as JSON
    --out <file>        stage file                                            (default theatre-stage.html)
    --no-open           write the stage but don't open it
    --offline           use the advisory cache only; never touch the network
    --no-fallback       ask OSV.dev only; if it can't be reached, stop instead
                        of falling back to the npm registry
    --cache <dir>       advisory cache                         (default ~/.cache/theatre-of-dependencies)
    --no-anim           skip the growth sequence
    -v, --version       print the version
    -h, --help          this

  advisories come from OSV.dev. If OSV.dev can't be reached, npm packages are
  checked against the npm registry's bulk advisory endpoint instead (the one
  npm audit uses), and every output says so. If neither answers, theatre stops.

  exit codes  0 ok · 1 error (including: no advisory source reachable) · 3 gate failed
`;

function fail(msg) { process.stderr.write(`theatre: ${msg}\n`); process.exit(1); }

let args;
try {
  args = parseArgs({
    allowPositionals: true,
    options: {
      prod: { type: 'boolean' }, 'max-acts': { type: 'string' }, gate: { type: 'string' },
      json: { type: 'boolean' }, write: { type: 'string' }, out: { type: 'string' },
      'no-open': { type: 'boolean' }, offline: { type: 'boolean' }, cache: { type: 'string' },
      'no-fallback': { type: 'boolean' },
      'no-anim': { type: 'boolean' }, version: { type: 'boolean', short: 'v' }, help: { type: 'boolean', short: 'h' },
    },
  });
} catch (e) { fail(`${e.message}\n${HELP}`); }

const { values: o, positionals } = args;
if (o.version) { console.log(VERSION); process.exit(0); }
const [cmd = 'help', target] = positionals;
if (o.help || cmd === 'help' || !['scan', 'stage', 'demo'].includes(cmd)) {
  process.stdout.write(HELP);
  process.exit(o.help || cmd === 'help' ? 0 : 1);
}
if (o.gate && !['open', 'half'].includes(o.gate)) fail('--gate takes open or half');
const maxActs = o['max-acts'] ? Number.parseInt(o['max-acts'], 10) : 7;
if (!(maxActs >= 1 && maxActs <= 12)) fail('--max-acts must be 1–12');

const demo = cmd === 'demo';
// Fixture files are deliberately not named package*.json, so dependency scanners
// don't raise its intentionally vulnerable pins as alerts against this repo.
const path = resolve(demo ? join(ROOT, 'fixtures/vulnerable-shop/lockfile.fixture.json') : target ?? '.');
const cacheDir = o.cache ? resolve(o.cache) : demo ? join(ROOT, 'fixtures/vulnerable-shop/.osv-cache') : join(homedir(), '.cache/theatre-of-dependencies');
const quiet = !!o.json;
const log = (m) => { if (!quiet) process.stderr.write(`  ${colorOn ? '\x1b[2m' : ''}${m}${colorOn ? '\x1b[0m' : ''}\n`); };
// A degraded source is never quiet: warnings reach stderr even under --json.
const warn = (m) => process.stderr.write(`  ${colorOn ? '\x1b[38;2;240;113;120m' : ''}! ${m}${colorOn ? '\x1b[0m' : ''}\n`);

try {
  const terrain = loadTerrain(path);
  const shown = relative(process.cwd(), terrain.file) || terrain.file;
  const offline = o.offline || demo;
  const osv = new OSV({ cacheDir, offline, log });
  // Offline never touches the network, so it has nothing to fall back to.
  const sources = [{ name: 'osv', label: 'OSV.dev', client: osv }];
  if (!offline && !o['no-fallback']) sources.push({ name: 'npm-registry', label: 'the npm registry', client: new NpmAdvisory({ log }) });
  const chain = new AdvisoryChain(sources, { warn });
  const food = await gatherFood(terrain, chain, { prod: o.prod });
  const source = chain.report;
  const sourceLine = source.fellBack
    ? `${source.label} (fell back: ${source.attempts.map((a) => `${a.label} unreachable, ${a.reason}`).join('; ')})`
    : source.label;
  if (osv.stats.missing) log(`${osv.stats.missing} lookups missing from the offline cache — results are incomplete`);
  const organism = grow(terrain, food);
  const ritual = stageRitual(terrain, food, organism, { maxActs });

  if (o.json) {
    process.stdout.write(JSON.stringify({
      version: VERSION, file: shown, project: terrain.project,
      terrain: { packages: terrain.nodes.length - 1, edges: terrain.edges.length },
      organism: { steps: organism.steps, converged: organism.converged, gamma: organism.params.gamma },
      advisorySource: { answered: source.answered, fellBack: source.fellBack, attempts: source.attempts,
        uncovered: source.uncovered, unreadableRanges: source.unreadable },
      state: ritual.state.label, coverage: ritual.coverage, closable: ritual.fixable,
      acts: ritual.acts.map((a) => ({ name: a.name, version: a.version, coverage: a.coverage,
        closes: a.items.map((it) => ({ name: it.name, version: it.version, fixed: it.fixed, alsoVia: it.sharedWith,
          advisories: it.advisories.map((x) => ({ id: x.id, aliases: x.aliases, label: x.label, score: x.score, fixed: x.fixed })) })) })),
      secondOpinion: ritual.secondOpinion,
      unfixed: ritual.unfixed.map((f) => ({ name: f.name, version: f.version, advisories: f.advisories.map((x) => x.id) })),
      script: { ...scriptOf(ritual), majorJumps: ritual.overrides.majors },
    }, null, 2) + '\n');
  } else {
    if (!o['no-anim'] && food.length) await performGrowth(terrain, organism, ritual);
    process.stdout.write(playbill(terrain, food, organism, ritual, { file: shown, source }));
    process.stdout.write('\n' + scriptBlock(ritual));
  }

  if (o.write) {
    writeFileSync(resolve(o.write), JSON.stringify(scriptOf(ritual), null, 2) + '\n');
    log(`script written to ${o.write}`);
  }

  if (cmd === 'stage' || demo) {
    const out = resolve(o.out ?? 'theatre-stage.html');
    mkdirSync(dirname(out), { recursive: true });
    const date = new Date().toISOString().slice(0, 10);
    writeFileSync(out, renderStage(stageData(terrain, food, organism, ritual, { file: shown, date, version: VERSION, source: sourceLine })));
    log(`stage written to ${relative(process.cwd(), out) || out}`);
    if (!o['no-open'] && !quiet) {
      const opener = process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'explorer' : 'xdg-open';
      spawn(opener, [out], { stdio: 'ignore', detached: true }).on('error', () => log(`open it yourself: ${out}`)).unref();
    }
  }

  if (o.gate) {
    // A gate can't pass on a scan that didn't see everything: when the fallback
    // left packages unchecked (an ecosystem it doesn't cover), the gate fails.
    if (source.uncovered.length) {
      warn(`gate: ${source.uncovered.length} package${source.uncovered.length === 1 ? '' : 's'} went unchecked while ${source.label} answered — an incomplete scan can't pass the gate`);
      process.exit(3);
    }
    const bar = STATES.findIndex((s) => s.key === o.gate);
    const at = STATES.findIndex((s) => s.key === ritual.state.key);
    if (at >= bar) { log(`gate: ${ritual.state.label} is at or below ${o.gate.toUpperCase()}`); process.exit(3); }
  }
} catch (e) {
  // AdvisoryOutage already names every source and its reason. Anything else is
  // printed as it is: a non-outage error is a bug, and fallback must not hide it.
  fail(e.message);
}
