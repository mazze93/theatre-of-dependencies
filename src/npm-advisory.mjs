// npm registry advisory client: the fallback when OSV.dev is unreachable.
//
// Endpoint: POST https://registry.npmjs.org/-/npm/v1/security/advisories/bulk
// with { name: [versions…] }, the same call `npm audit` makes (npm/cli docs,
// npm-audit "Bulk Advisory Endpoint"). Each advisory carries id, url, title,
// severity, vulnerable_versions and, in practice, a CVSS vector. The reply is
// keyed by package name, not version, so membership is re-checked here for
// every installed version with satisfies().
//
// The reply has no patched version. A range like "<=4.17.23" says where the
// flaw ends, not where the fix is, so for those the package's published
// versions are read (GET /{name}, abbreviated metadata) and the fix is the
// lowest release above the range: what npm audit does. If that read fails,
// the advisory is kept with no fix version and the run says so.
//
// Advisories are reshaped into OSV records (id from the GitHub advisory URL,
// a SEMVER range, CVSS_V3 severity), so feed.mjs reads both sources the same.
// npm only: packages from other ecosystems come back as `uncovered`.

import { HttpError, readJson, reasonOf } from './advisory-source.mjs';
import { satisfies, rangeToEvents, needsPublished } from './semver.mjs';

const REGISTRY = 'https://registry.npmjs.org';
const BULK = '/-/npm/v1/security/advisories/bulk';
const SOURCE = 'npm registry';

// Pure: one bulk advisory → an OSV-shaped record for package `name`.
// `published` (the package's version list) lets "<=X" ranges carry a fix.
// The registry path for a package name. A scoped name keeps its leading @ and
// has its one slash escaped (@scope%2Fname), the form npm itself requests.
// Everything else is percent-encoded, so a malformed name read from a lockfile
// or SBOM (extra slashes, "..", "?" or "#") stays inside its own path segment
// and can't reach another registry endpoint.
export function packumentPath(name) {
  const scoped = name.startsWith('@');
  return `/${scoped ? '@' : ''}${encodeURIComponent(scoped ? name.slice(1) : name)}`;
}

export function toOsvRecord(name, adv, published = null) {
  const ghsa = /\/advisories\/(GHSA-[0-9a-z-]+)/i.exec(adv.url ?? '')?.[1];
  const vector = adv.cvss?.vectorString;
  let ranges;
  try { ranges = [{ type: 'SEMVER', events: rangeToEvents(adv.vulnerable_versions, published) }]; }
  catch { ranges = []; }   // unreadable range: no fix version can be read from it
  return {
    id: ghsa ?? `NPM-${adv.id}`,
    aliases: [],
    summary: adv.title ?? '',
    severity: typeof vector === 'string' && vector.startsWith('CVSS:3') ? [{ type: 'CVSS_V3', score: vector }] : [],
    database_specific: { severity: typeof adv.severity === 'string' ? adv.severity.toUpperCase() : undefined,
      source: 'npm-bulk', npm_id: adv.id, url: adv.url },
    affected: [{ package: { name, ecosystem: 'npm' }, ranges }],
  };
}

export class NpmAdvisory {
  constructor({ fetchImpl = globalThis.fetch, log = () => {}, timeoutMs = 30_000 } = {}) {
    this.fetch = fetchImpl; this.log = log; this.timeoutMs = timeoutMs;
  }

  static covers(node) { return node.ecosystem === 'npm' && !!node.name && !!node.version; }

  async #post(body) {
    const res = await this.fetch(`${REGISTRY}${BULK}`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body), signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) throw new HttpError(SOURCE, BULK, res.status);
    return readJson(res, SOURCE, BULK);
  }

  // Published versions of one package, from the abbreviated metadata document.
  async #published(name) {
    const path = packumentPath(name);
    const res = await this.fetch(`${REGISTRY}${path}`, {
      headers: { accept: 'application/vnd.npm.install-v1+json' }, signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) throw new HttpError(SOURCE, path, res.status);
    const doc = await readJson(res, SOURCE, path);
    return Object.keys(doc?.versions ?? {});
  }

  // nodes → { hits: Map(nodeId → [{id}]), records: Map(id → OSV-shaped record),
  //           uncovered: ['name@version'], unreadable: ['why'] }
  async lookup(nodes) {
    const covered = nodes.filter(NpmAdvisory.covers);
    const uncovered = nodes.filter((n) => !NpmAdvisory.covers(n)).map((n) => `${n.name}@${n.version}`);
    const hits = new Map(), records = new Map(), unreadable = [];
    if (!covered.length) return { hits, records, uncovered, unreadable };

    // No prototype: "constructor" and "toString" are legal package names, and
    // on a plain object they'd resolve to inherited functions, not arrays.
    const body = Object.create(null);
    for (const n of covered) (body[n.name] ??= []).includes(n.version) || body[n.name].push(n.version);
    this.log(`querying the npm registry for ${covered.length} packages`);
    const reply = await this.#post(body);
    if (!reply || typeof reply !== 'object' || Array.isArray(reply)) {
      throw new Error('npm registry bulk advisory reply is not an object keyed by package name');
    }

    // 1. Which advisories reach which installed version.
    const matched = new Map();   // node → [adv]
    for (const n of covered) {
      const found = [];
      for (const adv of Object.hasOwn(reply, n.name) && Array.isArray(reply[n.name]) ? reply[n.name] : []) {
        let inside;
        try { inside = satisfies(n.version, adv.vulnerable_versions); }
        catch (e) {
          // An unreadable range is kept and counted, not dropped: the advisory
          // stays on the record with no fix version, and the run says so.
          unreadable.push(`${n.name} ${adv.url ?? adv.id}: ${e.message}`);
          inside = true;
        }
        if (inside) found.push(adv);
      }
      matched.set(n, found);
    }

    // 2. Published versions, only for packages whose matched ranges need them.
    const want = new Set();
    for (const [n, advs] of matched) {
      if (advs.some((a) => { try { return needsPublished(a.vulnerable_versions); } catch { return false; } })) want.add(n.name);
    }
    const published = new Map(), names = [...want];
    if (names.length) this.log(`reading published versions of ${names.length} packages to find their fixes`);
    let next = 0;
    const worker = async () => {
      while (next < names.length) {
        const name = names[next++];
        try { published.set(name, await this.#published(name)); }
        catch (e) { unreadable.push(`${name}: published versions unreachable (${reasonOf(e)}), fix version unknown`); }
      }
    };
    await Promise.all(Array.from({ length: Math.min(8, names.length) }, worker));

    // 3. Records, shaped like OSV's.
    for (const [n, advs] of matched) {
      const found = [];
      for (const adv of advs) {
        const rec = toOsvRecord(n.name, adv, published.get(n.name) ?? null);
        const prior = records.get(rec.id);
        if (!prior) records.set(rec.id, rec);
        else if (!prior.affected.some((a) => a.package.name === n.name)) prior.affected.push(...rec.affected);
        found.push({ id: rec.id });
      }
      hits.set(n.id, found);
    }
    return { hits, records, uncovered, unreadable };
  }
}
