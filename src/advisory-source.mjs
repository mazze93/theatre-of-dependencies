// Advisory sources in order, with a fallback that cannot hide itself.
//
// OSV.dev is asked first. If it can't be reached (network down, DNS, timeout,
// HTTP 408/429/5xx, or a body that isn't JSON), the next source is asked, and
// the report says so: which source answered, which ones failed and why. Any
// other failure (an HTTP 400, a bug in the client) is not an outage and is
// thrown as it is, because falling back over a bug would bury it. When every
// source is unreachable, the scan stops with AdvisoryOutage: there is no
// "no advisories found" result that is really "no one answered".

// An HTTP response that wasn't ok. `status` lets the chain tell outage from bug.
export class HttpError extends Error {
  constructor(source, path, status) {
    super(`${source} ${path} → HTTP ${status}`);
    this.name = 'HttpError'; this.status = status;
  }
}

// A 200 whose body isn't JSON: a captive portal, a proxy page, a cut transfer.
export class BadBody extends Error {
  constructor(source, path, cause) {
    super(`${source} ${path} → response was not JSON`, { cause });
    this.name = 'BadBody';
  }
}

// Every source was unreachable. `attempts` keeps each source's reason.
export class AdvisoryOutage extends Error {
  constructor(attempts) {
    super(`no advisory source could be reached — ${attempts.map((a) => `${a.label}: ${a.reason}`).join('; ')}. ` +
      'Nothing was scanned. Re-run with --offline to use cached advisories.');
    this.name = 'AdvisoryOutage'; this.attempts = attempts;
  }
}

const NET = /fetch failed|ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ECONNRESET|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|UND_ERR|socket hang up|timeout/i;

// Pure: is this error "the source is out of reach" (fall back) or not (throw)?
export function isUnreachable(err) {
  if (!err) return false;
  if (err.name === 'TimeoutError' || err.name === 'AbortError' || err.name === 'BadBody') return true;
  if (err.name === 'HttpError') return err.status === 408 || err.status === 429 || err.status >= 500;
  return NET.test(`${err.message ?? ''} ${err.code ?? ''} ${err.cause?.code ?? ''} ${err.cause?.message ?? ''}`);
}

// A short reason for the record: the network code when there is one.
// Only string codes count: AbortSignal.timeout() rejects with a DOMException
// whose legacy numeric code (23 for TimeoutError, 20 for AbortError) means
// nothing on a playbill, so those two are named instead.
export function reasonOf(err) {
  if (err?.name === 'TimeoutError') return 'timeout';
  if (err?.name === 'AbortError') return 'aborted';
  const code = [err?.cause?.code, err?.code].find((c) => typeof c === 'string' && c !== '');
  return code ?? err?.message ?? String(err);
}

// Read a JSON body, turning a non-JSON one into BadBody.
export async function readJson(res, source, path) {
  try { return await res.json(); } catch (e) { throw new BadBody(source, path, e); }
}

// sources: [{ name, label, client }] where client.lookup(nodes) → { hits, records, uncovered }.
// After lookup(), `report` holds what happened, for the playbill, the stage and --json.
export class AdvisoryChain {
  constructor(sources, { warn = () => {} } = {}) {
    if (!sources.length) throw new Error('AdvisoryChain needs at least one source');
    this.sources = sources; this.warn = warn; this.report = null;
  }

  async lookup(nodes) {
    const attempts = [];
    for (let i = 0; i < this.sources.length; i++) {
      const { name, label, client } = this.sources[i];
      try {
        const result = await client.lookup(nodes);
        const uncovered = result.uncovered ?? [], unreadable = result.unreadable ?? [];
        this.report = { answered: name, label, fellBack: i > 0, attempts, uncovered, unreadable };
        if (uncovered.length) {
          this.warn(`${uncovered.length} package${uncovered.length === 1 ? '' : 's'} outside ${label}'s reach went unchecked — results are incomplete`);
        }
        if (unreadable.length) {
          this.warn(`${unreadable.length} advisory range${unreadable.length === 1 ? '' : 's'} from ${label} not understood — kept on the record with no fix version`);
        }
        return result;
      } catch (err) {
        if (!isUnreachable(err)) throw err;
        attempts.push({ source: name, label, reason: reasonOf(err) });
        const next = this.sources[i + 1];
        if (next) this.warn(`${label} unreachable (${reasonOf(err)}) — falling back to ${next.label}`);
      }
    }
    throw new AdvisoryOutage(attempts);
  }
}
