# DECISION-002: the npm registry as Theatre's second advisory source

**Date:** 2026-12-02 · **Version:** 0.3.0 · **Branch:** `feat/advisory-fallback-npm`
**Drafted by:** Claude (Opus 5.5), from a task Mazze LeCzzare Frazer handed over. Merge is his.
**Trigger (recorded in his task list, not re-verified here):** on 2026-11-30 OSV.dev was unreachable and Theatre couldn't scan checkmate; `npm audit` ran instead and found 10 advisories, 4 high.

## Summary

- **When OSV.dev is unreachable, ask the npm registry's bulk advisory endpoint** (`POST registry.npmjs.org/-/npm/v1/security/advisories/bulk`), the call `npm audit` makes.
- **Fall back only on an outage**: network or DNS failure, timeout, HTTP 408, 429 or 5xx, or a body that isn't JSON. Any other failure (HTTP 400, a client bug) is thrown unchanged, because falling back over a bug would bury it.
- **The fallback is never quiet.** stderr warns even under `--json`; the playbill shows `THE SOURCE … fell back (OSV.dev unreachable: <reason>)`; `--json` has `advisorySource`; the stage names the source.
- **No answer is not "no advisories."** If every source is unreachable the scan stops (exit 1) and names each source and its reason.
- **A CI gate can't pass an incomplete scan.** When the fallback leaves packages unchecked (another ecosystem), `--gate` exits 3.

## Why the npm registry, not the GitHub Advisory REST API

| | npm registry bulk endpoint | GitHub `GET /advisories` |
|---|---|---|
| Independent of OSV.dev | yes (npm, Inc.) | yes (GitHub) |
| Worked on 2026-11-30 when OSV.dev didn't | yes, `npm audit` used it | not tried |
| Credentials | none | effectively a token: 60 requests/hour unauthenticated |
| Calls per scan | one POST, plus one metadata read per package whose advisory gives no fix | one GET per page of results |
| Ecosystems | npm only | many |

A fallback that needs a token fails in exactly the moment it's needed, and Mazze's tokens live in Proton Pass on his Mac, not in CI. Theatre's main input is an npm lockfile, so npm-only coverage covers the common case; the rest is reported as unchecked instead of passed.

## How the reply is read

- The reply is keyed by package **name**, not version, so each installed version is re-checked against `vulnerable_versions` with a small range reader (`satisfies`). Range syntax it can't read (`^`, `~`, x-ranges) throws, and the advisory is **kept** with no fix version and counted, never dropped.
- The reply has no patched version. `<X` is a fix at X. For `<=X` the package's published versions are read (abbreviated metadata) and the fix is the lowest release above X the range doesn't cover, as `npm audit` does. If that read fails, the fix is unknown and the run says so.
- Each advisory becomes an OSV-shaped record (GHSA id from its URL, a SEMVER range, CVSS_V3 severity), so `feed.mjs` treats both sources the same.

## Verification (2026-12-02, in a sandbox whose proxy refuses `api.osv.dev`)

- **Live:** `theatre scan` on `fixtures/vulnerable-shop` with an empty cache fell back from OSV.dev (`ENOTFOUND`) to the npm registry and found 30 vulnerable packages; the October OSV snapshot (`theatre demo`) has 31. The difference is three packages: `braces` and `sprintf-js` are only in the OSV snapshot, `follow-redirects` only in the live npm data. Fix versions agree for every other package except where the live npm data is newer than the snapshot (`body-parser`, `qs` 6.7.0, `serialize-javascript`).
- **Not explained here:** OSV's cached `GHSA-vfj7-8cjw-p6xm` (braces) and `GHSA-hp3w-g68c-fv3c` (sprintf-js) have no npm registry counterpart today. Live OSV.dev couldn't be reached to see whether they were since withdrawn.
- **Tests:** 30 pass at 4a07f9b (16 new); 31 after merging `main` with #4. Six mutations (hide `fellBack`, fall back over a 4xx, skip the version filter, silence the warning, skip the published-version read, report an outage as clean) each fail at least one test.
- **Code scanning (added 2026-12-02, after #8 brought CodeQL):** CodeQL flagged two lines on this branch. The registry path escaped only the first `/` of a package name, so a malformed name from a lockfile or SBOM could reach another registry endpoint; `packumentPath()` now percent-encodes the name as npm does (`@scope%2Fname`), with a test, and a seventh mutation (restoring the old escape) fails it. A test matched calls with an unanchored `https://registry.npmjs.org` prefix; it now matches the full origin with its trailing slash. 32 tests pass.
- **Bugbot review (added 2026-12-02, on 2944f48):** two findings, both confirmed and fixed. (1) A timed-out source was recorded by its DOMException legacy code, not by name; Bugbot said the code was `0`, Node 24 gives `23`, either way a number on the playbill. `reasonOf()` now names `timeout` and `aborted` and keeps only string network codes. (2) A dependency named `constructor` (a legal npm name) hit the inherited `Object.prototype` function while building the bulk query and threw a `TypeError`, which isn't an outage, so the scan stopped. The query is now a prototype-free object and the reply is read by own keys only. Each has a test, and reverting either fix fails its test (mutations eight and nine). 34 tests pass.
- **Touchstone probes:** OSV answering `querybatch` then failing on `/vulns/{id}` falls back cleanly (held). A scoped package (`@babel/traverse`) resolves its fix against the live registry (held, 7.23.2). A CycloneDX SBOM with a PyPI component passed `--gate open` with exit 0 while the package went unchecked (**did not hold**); fixed so the gate exits 3, re-probed (held).

## Perimeter (not checked)

- Live OSV.dev responses: unreachable from where this was built.
- A private npm registry: the fallback always asks `registry.npmjs.org`.
- Very large lockfiles in one bulk POST: `npm audit` sends the whole tree the same way; no size limit is documented.
- The checkmate scan itself: not re-run here.

## Sources

- npm/cli docs, `npm audit`, "Bulk Advisory Endpoint" (`docs/lib/content/commands/npm-audit.md`): the endpoint, payload and response fields.
- GitHub docs, "Rate limits for the REST API": the unauthenticated primary limit.
