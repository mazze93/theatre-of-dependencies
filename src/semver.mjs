// Just enough semver to place an installed version inside an OSV range.
// Prerelease tags sort before their release, per semver §11; build metadata is ignored.

function parse(v) {
  const [core, pre] = String(v).replace(/^v/, '').split('+')[0].split(/-(.*)/s);
  const nums = core.split('.').map((n) => Number.parseInt(n, 10) || 0);
  while (nums.length < 3) nums.push(0);
  return { nums, pre: pre ? pre.split('.') : [] };
}

export function compare(a, b) {
  const A = parse(a), B = parse(b);
  for (let i = 0; i < 3; i++) if (A.nums[i] !== B.nums[i]) return A.nums[i] < B.nums[i] ? -1 : 1;
  if (!A.pre.length || !B.pre.length) return A.pre.length ? -1 : B.pre.length ? 1 : 0;
  for (let i = 0; i < Math.max(A.pre.length, B.pre.length); i++) {
    const x = A.pre[i], y = B.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx && ny && +x !== +y) return +x < +y ? -1 : 1;
    if (nx !== ny) return nx ? -1 : 1;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

// The lowest `fixed` event that closes the range containing `version`, or null
// when the advisory has no fix for this line (the break that is kept).
export function fixedFor(version, ranges) {
  let best = null;
  for (const r of ranges ?? []) {
    if (r.type !== 'SEMVER' && r.type !== 'ECOSYSTEM') continue;
    let introduced = null;
    for (const e of r.events ?? []) {
      if (e.introduced !== undefined) introduced = e.introduced;
      const end = e.fixed ?? e.last_affected;
      if (end === undefined || introduced === null) continue;
      const inside =
        (introduced === '0' || compare(version, introduced) >= 0) &&
        (e.fixed !== undefined ? compare(version, end) < 0 : compare(version, end) <= 0);
      if (inside && e.fixed !== undefined && (!best || compare(e.fixed, best) < 0)) best = e.fixed;
      introduced = null;
    }
  }
  return best;
}

// ── npm range syntax (advisory `vulnerable_versions`) ────────────────────────
// The npm registry's bulk advisory endpoint states each advisory's reach as an
// npm range: "<4.17.21", ">=3.7.0 <4.17.19", ">=1.0.0 <1.2.3 || >=2.0.0 <2.0.5".
// Only the comparator forms advisories actually use are read: <, <=, >, >=, =,
// a bare version, and "*". Anything else (^, ~, x-ranges, hyphen ranges)
// throws, so an unreadable range is reported, never guessed at.

const CMP = /^(<=|>=|<|>|=)?v?(\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;

function clauses(range) {
  const text = String(range ?? '').trim();
  if (!text) throw new Error('empty range');
  return text.split('||').map((part) => {
    const tokens = part.trim().replace(/(<=|>=|<|>|=)\s+/g, '$1').split(/\s+/).filter(Boolean);
    if (!tokens.length || (tokens.length === 1 && tokens[0] === '*')) return [];
    return tokens.map((t) => {
      const m = CMP.exec(t);
      if (!m) throw new Error(`unsupported range syntax "${t}" in "${text}"`);
      return { op: m[1] ?? '=', v: m[2] };
    });
  });
}

const TEST = {
  '<': (c) => c < 0, '<=': (c) => c <= 0, '>': (c) => c > 0, '>=': (c) => c >= 0, '=': (c) => c === 0,
};

// True when `version` falls inside the npm range. Throws on syntax it can't read.
export function satisfies(version, range) {
  return clauses(range).some((cs) => cs.every(({ op, v }) => TEST[op](compare(version, v))));
}

// The same range as OSV-style SEMVER events, so fixedFor() reads it like any
// OSV record: an upper "<X" is a fix at X. An upper "<=X" (or an exact "=X")
// names the last affected version, not the fix. When the package's published
// versions are known, the fix is the lowest release above X that the range
// doesn't cover (how npm audit finds one). Without them, or when nothing above
// X is clean yet, the event stays last_affected: no fix on that line.
// A lower bound becomes `introduced` (">X" is stored as introduced X;
// satisfies() is what decides membership).
export function rangeToEvents(range, published = null) {
  const events = [];
  const nextClean = (above) => (published ?? [])
    .filter((v) => !String(v).includes('-') && compare(v, above) > 0 && !satisfies(v, range))
    .reduce((m, v) => (m === null || compare(v, m) < 0 ? v : m), null);
  const close = (last) => {
    const fix = nextClean(last);
    events.push(fix ? { fixed: fix } : { last_affected: last });
  };
  for (const cs of clauses(range)) {
    const lower = cs.find((c) => c.op === '>=' || c.op === '>');
    const upper = cs.find((c) => c.op === '<' || c.op === '<=');
    const exact = cs.find((c) => c.op === '=');
    if (exact) { events.push({ introduced: exact.v }); close(exact.v); continue; }
    events.push({ introduced: lower ? lower.v : '0' });
    if (upper?.op === '<') events.push({ fixed: upper.v });
    else if (upper?.op === '<=') close(upper.v);
  }
  return events;
}

// True when the range has a clause whose fix can only be found from the
// package's published versions ("<=X" or "=X").
export function needsPublished(range) {
  return clauses(range).some((cs) => cs.some((c) => c.op === '<=' || c.op === '='));
}
