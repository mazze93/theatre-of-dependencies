# Theatre of Dependencies

> `seed` · v0.3.0 · Node ≥ 20 · zero dependencies · MIT

A slime mold reads your dependency graph and stages an **upgrade ritual**: the
smallest set of direct dependencies to act on, in order, with exactly how much
of your vulnerable surface each act closes, and the `package.json` patch that
does it.

```
theatre demo                      # bundled fixture, offline: the whole show
theatre scan .                    # your project: growth in the terminal, then the playbill
theatre stage .                   # …and the animated stage, opened in your browser
```

## What it does

1. **Terrain.** Reads an npm v2/v3 `package-lock.json` (resolving nested
   `node_modules` the way Node does) or a CycloneDX JSON SBOM (any ecosystem,
   via purl). In an npm workspaces project the members fold into the project:
   everything any member declares, dev dependencies included, is an entrance.
2. **Food.** Asks [OSV.dev](https://osv.dev) which installed versions have
   advisories. Each vulnerable package becomes a food source weighted by
   severity: CVSS v3 computed exactly where a vector exists, otherwise the
   advisory database's label. If OSV.dev can't be reached, npm packages are
   checked against the npm registry's bulk advisory endpoint instead (the one
   `npm audit` uses). The fallback is never quiet: stderr warns (even under
   `--json`), the playbill prints `THE SOURCE … fell back`, `--json` carries
   `advisorySource`, and the stage names the source. If neither answers, the
   scan stops with exit 1 rather than report "nothing found". See
   `docs/DECISION-002-advisory-fallback.md`.
3. **The organism.** A multi-commodity form of Tero et al.'s
   *Physarum* model (Science, 2010). Each food source pushes current toward
   your project through every dependency chain that can deliver it. Tubes
   that carry current thicken. With γ = 1.8, rival routes compete until one
   wins. Tubes that carry nothing starve. Typically about 7% of the terrain
   survives.
4. **The ritual.** The entrances, meaning the direct dependencies whose tubes
   survive, become acts, ordered by flux. **Coverage is computed exactly, not
   read off the organism.** An advisory counts as closed only when *every*
   direct dependency it can enter through is in the ritual. When the
   organism's choice leaves a shared entrance open, the report says so; when
   an exact greedy cut over the same budget beats it, that shows up as a
   "second opinion".
5. **The script.** For each act, an npm `overrides` block scoped under that
   act, so a fix lands only in the subtree the act claims. When one act
   carries a package on two major lines, each copy is scoped under its own
   parent, so neither is dragged onto the other's fix line. Vulnerable direct
   dependencies get a version bump instead, because npm rejects overriding a
   direct dependency (`EOVERRIDE`); in a workspaces project the bump is listed
   under `workspaces` for the member manifest that declares it. Major-version
   jumps are flagged.
6. **The break is kept.** Advisories with no published fix are listed in coral
   and stay on the record. They aren't folded into a percentage.

**State** uses the three-state discipline from the spine: `CLOSED` when the
ritual closes ≥ 92% of the vulnerable surface, `HALF-OPEN` at ≥ 60%, and
`OPEN` below that.

## The stage

`theatre stage` writes a single self-contained HTML file and opens it. Every
animated frame is a recorded solver step; nothing is scripted.

| Phase | What you see |
|---|---|
| Overture | Every package and every tube, lit. The organism reaches everywhere. |
| Growth | Current flows home from the vulnerable packages; unfed tubes starve; rival routes compete. |
| Ritual | Act by act, gold lacquer runs out from the heart along each claimed vein and seals it (kintsugi); closed packages turn teal; the coverage numeral climbs. |
| Coda | What's left: the ritual's result, the unfixable packages in coral, and the script with a copy button. |

Keys: `space` play/pause · `←` `→` scrub · `R` replay · `H` clean mode (hides
the chrome for recording) · `1`–`9` jump to an act. Add `?clean` to the URL to
start in clean mode, or `?t=12.5` to seek and hold, which is useful for stills.

**Recording tip:** open the stage full-screen at 1600×940 or larger, press `H`,
then `R`, and record about 35 seconds.

## CLI

```
theatre scan  [path]     read a lockfile or SBOM, grow the organism, print the playbill
theatre stage [path]     the same, then write and open the animated stage (HTML)
theatre demo             run both on the bundled vulnerable-shop fixture, offline

  --prod              ignore devDependencies
  --max-acts <n>      longest ritual to stage (default 7)
  --gate open|half    exit 3 if the ritual leaves the project at or below this state
  --json              machine-readable result on stdout
  --write <file>      also write the script (bumps + overrides) as JSON
  --out <file>        stage file (default theatre-stage.html)
  --no-open           write the stage but don't open it
  --offline           advisory cache only; never touch the network
  --no-fallback       OSV.dev only; stop instead of asking the npm registry
  --cache <dir>       advisory cache (default ~/.cache/theatre-of-dependencies)
  --no-anim           skip the terminal growth sequence
```

Exit codes: `0` ok · `1` error · `3` gate failed. Output honours `NO_COLOR` and
falls back to plain text when stdout isn't a TTY.

CI gate:

```yaml
- run: node path/to/theatre/bin/theatre.mjs scan . --no-anim --gate open
```

## Verified

- `npm test`: 34 tests. The 19 in `test/advisory-fallback.test.mjs` prove the
  fallback triggers on an OSV.dev outage (DNS failure, timeout, 5xx, non-JSON
  body), never on a bug (HTTP 400), stays visible in every output, fails a CI
  gate when packages went unchecked, stops loudly when both sources are down,
  keeps a malformed package name from reaching another registry endpoint, and
  handles packages named `constructor` or `toString`; nine deliberate mutations of the fallback code each fail at least one of
  them. The other 15 cover CVSS against the FIRST formula, OSV range
  matching, nested lockfile resolution, npm workspaces, route competition and
  starvation, exact-cut coverage, scoped overrides (including one package on
  two major lines, and name@version keys where a name recurs), workspace bumps for every declaring manifest, zero coverage credit for disconnected packages, `</script>` escaping of attacker-named
  packages, and the CLI exit codes.
- On a real npm workspaces app (agelace, 601 packages, 13 Dependabot alerts),
  v0.1.0 staged nothing because members were never joined to the project;
  v0.2.0 stages two acts that close every advisory with a published fix,
  once the lockfile is refreshed (see Limits).
- On the fixture, the set of packages carrying their own advisory matches
  `npm audit` exactly (30 of 30). See `docs/DECISION.md`.

## Security notes

- **Zero runtime dependencies.** Node built-ins only, so there is no supply
  chain to audit for the auditor.
- **What leaves the machine:** package names and versions, sent to
  `api.osv.dev` (Google), and, only when OSV.dev is unreachable, the npm
  package names and versions to `registry.npmjs.org` (npm, Inc.), plus a
  metadata read for packages whose advisory gives no fix version. Use
  `--no-fallback` to keep it to OSV.dev, or `--offline` with a warm cache for
  private projects you don't want to disclose.
- **The lockfile is untrusted input.** Cache filenames are hashed, never
  derived from package names. In the stage, data is JSON-escaped against
  `</script>` breakout and rendered with `textContent` only, and the page
  ships a CSP (`default-src 'none'`; inline script; Google Fonts only).
- **The stage makes no network calls** except the web fonts. It falls back to
  system fonts offline.

## Limits (stated, not hidden)

- The script is a starting point; run your tests after applying it.
- npm keeps lock entries that already exist when `overrides` change, so a
  plain `npm install` reports "up to date". The script prints the
  `npm update` to run. A nested copy can still survive that, flagged by
  `npm ls <name>` as `invalid`; delete that one entry from
  `package-lock.json` and run the `npm update` again. (Deleting top-level
  entries instead makes npm prune the package.)
  Overrides can push a transitive package past what its parent declares.
  Major jumps are flagged but not resolved.
- An act means "act on this entrance": bump it, override beneath it, or
  replace it. Whether simply upgrading the direct dependency pulls in the
  fixed transitive version isn't checked yet (that needs registry metadata).
- No support for npm v1 lockfiles, pnpm, yarn, or SPDX. Workspace globs are
  not read; members are found from the lockfile's own member entries. CycloneDX covers
  other ecosystems for reading the graph, but the `overrides` script is
  npm-only.
- The npm registry fallback covers npm packages only. Other ecosystems in a
  CycloneDX SBOM go unchecked while OSV.dev is down; the run says how many,
  and `--gate` fails (exit 3) rather than pass an incomplete scan.
- The fallback doesn't use or write the advisory cache, so `--offline` after
  a fallback run still has only what OSV.dev last returned. `--offline` never
  falls back.
- The npm registry's advisories are GitHub-reviewed advisories only; OSV.dev
  also aggregates other databases, so the two can differ (on the fixture,
  two OSV.dev advisories cached in October had no npm registry counterpart
  on 2026-12-02).
- Severity weighting: the worst advisory counts fully and each further one
  adds a quarter. That's a judgment call, documented in `src/feed.mjs`.

## Layout

```
bin/theatre.mjs        CLI
src/graph.mjs          lockfile + CycloneDX → terrain
src/osv.mjs            OSV client + hashed on-disk cache
src/npm-advisory.mjs   npm registry bulk advisory client (the fallback)
src/advisory-source.mjs  source chain: outage vs bug, fallback report, AdvisoryOutage
src/severity.mjs       CVSS v3.x base score, label fallback
src/semver.mjs         version ordering, fix-line selection, npm range reading
src/feed.mjs           advisories → weighted food
src/physarum.mjs       the organism (multi-commodity Tero model, PCG solver)
src/ritual.mjs         acts, exact-cut coverage, second opinion, overrides
src/render-term.mjs    terminal growth sequence + playbill
src/stage.mjs          stage data + safe embedding
stage/template.html    the stage
fixtures/vulnerable-shop/  2020-era storefront lockfile + OSV snapshot (offline demo); files are
                           named *.fixture.json so scanners don't alert on its deliberate pins
docs/DECISION.md       why this, not kintsugi (high-signal-engine dogfood)
docs/DECISION-002-advisory-fallback.md  why the npm registry is the second source
```

---

Part of the *Intentional Fragility* body of work, on the
[spine](https://mazzeleczzare.com/intentional-fragility/).
