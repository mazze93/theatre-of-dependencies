---
title: "Parity CI: a lacuna map of advisory registries"
spec: parity-ci
version: 0.2.1
status: draft (prototype spec, not an implementation)
date: 2026-12-03
requested_by: Mazze LeCzzare Frazer (PR #6 comment, 2026-12-02T12:30:56Z; task thread, 2026-12-02T12:33:38Z; n-1 defined in task thread, 2026-12-02T15:17:36Z)
supersedes: parity-ci_v0.2.0.md (v0.1.0 and v0.2.0 kept unchanged beside this file)
corrects: §2, §12, §13 of v0.2.0, on evidence from draft PR #9 (docs/writeups/evidence/2026-12-03/) re-checked against github/advisory-database raw JSON at 2026-12-03T16:44Z
drafted_with: Claude (Claude Duet task thread), touchstone posture
inspiration: mazze93/touchstone (touchstone-chain, touchstone-ledger, touchstone-integrity, touchstone-anchor)
builds_on: PR #6 feat/advisory-fallback-npm (unmerged; read, not modified)
tags: [theatre-of-dependencies, parity-ci, lacuna-map, advisory-registries, osv, ghsa, npm, spec]
---

# Parity CI: a lacuna map of advisory registries

**v0.2.1 · draft · 2026-12-03** · corrects v0.2.0, which stays beside this file with v0.1.0

> "a parity CI which compares across registries and streams the gaps where vulnerabilities are not reported or have been withdrawn. A lacuna map of n-1 for dependencies and their exploits that can report a livestream, spins a graph and can be tapped for threat landscape modeling and response"
> — Mazze, comment on PR #6, 2026-12-02

## 1. Purpose

Theatre asks one advisory source what is wrong with a dependency tree. PR #6 added a second source as a fallback, and the first live run showed the two sources disagree. Parity CI turns that disagreement into the product: it asks several sources the same question on a schedule, records where they differ, starting with withdrawn advisories that are still served, and keeps the record append-only so a gap can't quietly close.

**What "n-1" means (Mazze, 2026-12-02):**

> "I was considering n-1 to be the advisories that were withdrawn, which before were part of n reported, and still remain but which should be removed, but nonethless remain"

Two readings of "n-1" hold at once, and the map models both (Mazze, 2026-12-02: "both your meaning and mine can be true and modeled"):

- **Over time (residue):** the sources once reported *n* advisories. The issuing database withdrew one, so the correct set is now *n−1*, yet the withdrawn advisory is still served somewhere: a registry, a mirror, a downstream database, a scanner's cache. That leftover is **residue**: which withdrawn advisories are still served, by whom, and for how long after the withdrawal.
- **Across sources (coverage):** with *n* sources, an advisory listed by at most *n−1* of them for a package they all cover. This was v0.1.0's reading.

Residue is the sharper signal (something that should be gone still steers upgrades), so M1 starts there; the coverage comparison runs in the same pass.

## 2. What was checked for this spec

> **Correction in v0.2.1.** v0.2.0 said neither GitHub page showed a withdrawn notice. That was wrong. GitHub's own records in `github/advisory-database` say **GHSA-hp3w-g68c-fv3c (`sprintf-js`) was withdrawn 2026-10-22T19:21:04Z** and **GHSA-vfj7-8cjw-p6xm (`braces`) was withdrawn 2026-10-23T12:53:02Z**; both are filed under `github-reviewed` with their npm package named. The pages were read through a summarizing fetch tool, and the summary dropped the withdrawal, the dates and the review state. First reported in draft PR #9 (2026-12-03); re-fetched from raw.githubusercontent.com at 16:44 UTC, sha256 identical to PR #9's manifest (`38d9fe8b…` and `08c81bbf…`). The rest of this section is v0.2.0's record of 2026-12-02, with the two rows corrected.


Done in a cloud sandbox on 2026-12-02 between 12:34 and 12:40 UTC. That sandbox cannot reach `api.osv.dev` (proxy refuses the tunnel) or the GitHub REST advisories API (session-scoped), so GitHub data came from its public advisory pages.

| Case (fixture version) | npm registry, bulk endpoint, live | GitHub Advisory Database page | OSV | Reading |
|---|---|---|---|---|
| `sprintf-js` 1.0.3, GHSA-hp3w-g68c-fv3c | nothing returned | GitHub Reviewed, published 2026-09-24, **withdrawn 2026-10-22** (raw JSON; the page summary of 12-02 reported no withdrawal) | in Theatre's fixture cache, `modified` 2026-10-06, `withdrawn` null | **Residue (R3, cached) in Theatre.** npm returning nothing is correct. |
| `braces` 3.0.3, GHSA-vfj7-8cjw-p6xm | only GHSA-grv7-fg5c-xmjg, range `<3.0.3`, which 3.0.3 does not satisfy | GitHub Reviewed, package `braces`, published 2026-09-18, **withdrawn 2026-10-23** (raw JSON; the page summary of 12-02 reported unreviewed, no package, no withdrawal) | in Theatre's fixture cache, `modified` 2026-10-02, `withdrawn` null | **Residue (R3, cached) in Theatre.** npm not returning it is correct. |
| `follow-redirects` 1.16.1, GHSA-mrwp-f3q8-3g9p | returned, `>=1.16.0 <=1.16.1`, severity `"high"`, CVSS 3.1 score 5.9 | page failed to load | absent from the October cache | **Not a gap.** A newer advisory than the snapshot. It does carry a severity mismatch inside npm's own record (§5, G4). |

**Two of the three are residue, and the residue is in Theatre, not npm.** Both were withdrawn by GitHub in October; npm correctly stopped returning them; Theatre's bundled cache still holds the pre-withdrawal records, and `theatre demo --offline` flags both as live (PR #9 evidence, v0.3.0 at c2f2362). The gap PR #6 read as "missing in npm" was the instrument's own cache lagging the source. Residue still has to be searched for from the withdrawn side (§10), and this case shows why: diffing a cache against a live source made a correct registry look like the faulty one. A second lesson for §3 and §7: read GitHub data as raw OSV-format JSON, never through a rendered or summarized page (the reader is itself an instrument that can lie; see §13).

Two findings came out of the checking itself and shaped the spec:

- **The npm bulk endpoint filters by version on the server.** npm's docs say the reply holds advisories "for each dependency that matches the advisory range". A first query sent with wrong versions returned five old `follow-redirects` advisories and missed the current one. A parity check that queries npm with the wrong version universe will invent gaps (§7, L3).
- **The PR #6 difference compared a live source against a six-week-old cache.** That alone can manufacture a gap (§7, L6). The `follow-redirects` row is one.

PR #6's own fallback scan was re-run on the fixture with an empty cache: it fell back from OSV (`ENOTFOUND`) and flagged `follow-redirects` via GHSA-mrwp-f3q8-3g9p, fixed 1.16.2, which matches the live npm reply above.

## 3. Sources

| Source | How v0.1 reads it | What leaves the machine | Withdrawal signal | Why it's in |
|---|---|---|---|---|
| **OSV** | Bulk export: `gs://osv-vulnerabilities/npm/all.zip`, then `npm/modified_id.csv` (reverse-chronological; stop at the last processed timestamp). The full export includes withdrawn records. API (`/v1/querybatch`, `/v1/vulns/{id}`) only as a fallback. | Nothing in export mode | `withdrawn` timestamp field; absent means not withdrawn | Theatre's primary feed; aggregates many databases |
| **GitHub Advisory Database** | REST `GET /advisories` with `ecosystem=npm`, `type` = `reviewed`, `unreviewed`, `malware` (one sweep each), `is_withdrawn=true` sweep, `modified` window; cursor pagination, `per_page` ≤ 100. Mirror alternative: the `github/advisory-database` repo (OSV format, CC-BY 4.0). | Nothing about the user's tree; the request names only ecosystem and dates | `withdrawn_at` field; `is_withdrawn` filter | Every npm reply today linked its advisories to `github.com/advisories`, so this is the upstream to compare against |
| **npm registry** | `POST /-/npm/v1/security/advisories/bulk` with `{name: [versions]}` | Package names and versions | None documented; a disappearance is undeclared | What `npm audit` and PR #6's fallback use |

**Not in v0.1:** NVD and the CVE list (a CVE-level "rejected" signal would help G2, not checked here), Snyk (account and terms), Socket, deps.dev. Each is a candidate for v0.2 once its docs are read.

**The sources are not independent.** npm's advisory URLs point at GitHub's database, and OSV imports from GitHub. Three sources agreeing is weaker evidence than it looks; the ledger records lineage where a record states it (`aliases`, `upstream`, `database_specific`, the npm `url`) so a reader can see when "three sources" means one.

## 4. Identity

- **Advisory key:** the GHSA id where any source carries one; otherwise the source's own id. Merge ids through OSV `aliases`, which the schema defines as symmetric and transitive. Do not merge through `upstream` (transitive, not symmetric) or `related` (symmetric, not transitive).
- **Package key:** `(ecosystem, name)`, npm only in v0.1.
- **Version universe:** the package's published versions from the registry packument. Affected sets are compared as sets of published versions, never as range strings.

## 5. Gap taxonomy

### Residue (n−1 over time)

The **authority** for a withdrawal is the database that issued the advisory: GitHub for a GHSA id, the originating database for an OSV record imported from elsewhere. A **holder** is any place that serves advisories: OSV, npm's bulk endpoint, a mirror, Theatre's own cache.

| Kind | Meaning | How it's seen |
|---|---|---|
| **R1 SERVED** | Withdrawn by its authority, still served by a holder as live | npm bulk still returns the GHSA id for an affected version; OSV's record has no `withdrawn` field |
| **R2 FLAGGED BUT KEPT** | The holder marks it withdrawn but its consumers still act on it | a scanner that reads the record and ignores `withdrawn` |
| **R3 CACHED** | A cache holds a copy from before the withdrawal and doesn't refresh | Theatre's offline snapshot (§7, L14) |
| **R4 RESURRECTED** | Withdrawn, removed, then served again | seen once, gone, seen again in later observations |

Each residue lacuna carries `withdrawn_at` from the authority, `last_served_at` from the holder, and the **residue age** between them, measured by Parity CI's own observations. Residue age per holder is the threat-landscape number: how long each place keeps serving a withdrawal.

A grace window applies before R1 opens (§12): propagation takes time, and a holder one hour behind is not residue.

### Coverage (n−1 of n sources)

| Kind | Meaning | Example |
|---|---|---|
| **G1 MISSING** | Advisory present in at least one source, absent from another that covers the same package | `sprintf-js` in GitHub, not npm |
| **G1u UNMAPPED** | The record exists but carries no package, so it can't match any tree | `braces` GHSA-vfj7-8cjw-p6xm in GitHub |
| **G2 WITHDRAWN** | Declared withdrawn in one source, live in another | none observed yet |
| **G2v VANISHED** | Seen in an earlier observation, gone now, with no withdrawal marker. npm has no withdrawal field, so every npm disappearance lands here | candidate: `sprintf-js` if npm ever listed it (unknown) |
| **G3 RANGE** | Same advisory, different affected sets over the version universe | none observed yet |
| **G4 SEVERITY** | Labels differ across sources, or a label disagrees with its own score's CVSS band | npm labels GHSA-mrwp-f3q8-3g9p `high` with CVSS 3.1 score 5.9, which the CVSS 3.1 scale rates Medium |
| **G5 LAG** | All sources list it eventually; first sightings differ by more than a threshold, measured on Parity CI's own clock | `follow-redirects` against the October cache, had the cache been in window |
| **G6 UNREADABLE** | A record or range the parser cannot evaluate. A gap in the instrument, kept apart from the landscape | PR #6 already counts these as `unreadableRanges` |

## 6. The stream

**Two record types, one append-only JSONL file per ecosystem.**

```jsonc
// observation: what a source said, when, and the bytes it said it with
{"t":"obs","seq":1042,"observed_at":"2026-12-02T12:36:18Z","source":"npm-bulk",
 "request_sha256":"…","response_sha256":"…","raw":"blobs/ab/cd….json",
 "parser":"npm-bulk@0.1.0","records_in":3,"records_parsed":3,"records_unreadable":0,
 "prev":"<sha256 of previous line>"}

// residue event: a withdrawn advisory still served (illustrative values)
{"t":"lacuna","seq":1043,"event":"opened","kind":"R1","advisory":"GHSA-xxxx-xxxx-xxxx",
 "package":["npm","example-pkg"],"withdrawn_by":"ghsa","withdrawn_at":"2026-11-20T09:00:00Z",
 "served_by":["npm-bulk"],"last_served_at":"2026-12-02T12:36:18Z","residue_age_h":291,
 "evidence":[1040,1041,1042],"authority":"provisional",
 "prev":"<sha256 of previous line>"}
```

- **Chain:** each line's `prev` is `sha256(prev ‖ canonicalize(record))`, the Stratum ADR-003 link that `touchstone-chain` implements, genesis 64 zeros.
- **Anchor:** the head digest is published forward-only, on the `touchstone-anchor` contract: a strict extension is accepted, a fork is refused.
- **Status is a fold:** a lacuna's state is computed from its `opened` / `seen` / `closed` events, as `touchstone-ledger` folds transitions. Closing a lacuna appends a `closed` event with its evidence; the opening line stays.
- **Raw bytes are kept** content-addressed, so any lacuna can be re-derived by a later parser.
- **Authority** borrows touchstone's levels: `narrative` (a source's prose says so), `provisional` (one observation), `authoritative_verified` (two observations in separate runs, raw bytes kept, re-derived).
- **"Livestream" in v0.1** is the file: consumers tail it. A Theatre stage overlay that spins the graph (advisories × sources, edges for presence) reads the same file. A pushed feed is out of scope until the file format holds.

## 7. How it could lie or go blind (touchstone)

| # | Failure | Probe | Must happen |
|---|---|---|---|
| L1 | An outage reads as absence: source down, every advisory "missing" there | Serve 503, `ENOTFOUND`, timeout | `SOURCE_DOWN`, zero lacunae against that source (reuses PR #6's outage classes) |
| L2 | A partial reply reads as absence: a dropped page, truncated body | Serve page 1 of a GitHub cursor walk only; serve a cut JSON body | Run fails; no lacuna from that sweep |
| L3 | npm's server-side version filter: wrong versions, wrong answer | Query a known advisory with versions outside its range | Lacunae against npm only when every published version in the universe was asked about |
| L4 | Non-independent agreement counted as corroboration | Fixture where npm and OSV both cite one GHSA | Report shows one lineage, not three confirmations |
| L5 | Alias split: one vulnerability under two ids becomes two lacunae | Fixture with a GHSA/CVE alias pair | One advisory key |
| L6 | Stale comparison: an old snapshot against a live source | Feed an observation older than the window W | Comparison refused; both `observed_at` values recorded on every lacuna |
| L7 | Range strings compared as text | `<3.0.3` vs `>=0 <3.0.3` | Equal affected sets, no G3 |
| L8 | Parser drift drops records silently | Add an unknown field shape | `records_in = parsed + unreadable`, else fail |
| L9 | History rewritten to hide a withdrawal | Edit one past line | Chain check fails; anchor refuses the fork |
| L10 | Clock: a source's backdated `published` read as our sighting | Fixture with `published` in the past | G5 uses `observed_at` only; the source's claim is stored beside it |
| L11 | Hostile package names become paths or shell | Names with `../`, `$(...)`, NUL | Hashed blob paths as in `src/osv.mjs`; names never reach a shell |
| L12 | Quiet success: zero lacunae because nothing was really compared | A canary source fixture with one seeded lacuna, included in every run | Canary missing means the run is blind |
| L13 | Propagation delay read as residue | A withdrawal one hour old, still served | No R1 until the grace window passes; the delay is still recorded |
| L14 | Parity CI's own inputs hold residue | Theatre's offline mode reads its cache without TTL (`src/osv.mjs`), and `theatre demo` runs on an October snapshot | Every observation states whether it came from the network or a cache, and cached data never closes or opens residue |
| L15 | A withdrawal sweep that misses withdrawals | Serve the `is_withdrawn=true` sweep with one page dropped | Counts against `modified` sweeps reconcile, else BLIND |

## 8. Failing loudly

Run state escalates and never de-escalates within a run, after `touchstone-integrity`'s monotonic machine:

`CLEAN` → `DEGRADED` (a source down or partial; lacunae against it suppressed) → `BLIND` (canary missed, chain broken, or counts don't reconcile).

| Exit | State | CI |
|---|---|---|
| 0 | CLEAN, lacunae recorded or not | pass; lacunae are data |
| 4 | DEGRADED | fail, names each source and reason |
| 5 | BLIND | fail, names the probe that tripped |

Codes 1 and 3 keep their current meaning in Theatre (1 error, which PR #6 also uses for a total outage; 3 `--gate` failed). Every run writes a summary line to the ledger whatever its state, so a failed run is in the record too.

## 9. Privacy

- **Universe mode (default):** the packages compared are the ones named in OSV's and GitHub's npm records. OSV and GitHub are read whole; npm is queried only with those public names. No user's dependency tree leaves the machine.
- **Tree mode (opt-in):** checks a given lockfile. It sends that tree's names and versions to `registry.npmjs.org`, the same disclosure as `npm audit` and PR #6's fallback. Off unless a flag turns it on; private-scope names are never sent.
- The ledger holds only public advisory ids, public package names and digests.

## 10. First prototype milestone (M1)

**Scope:** npm only. Start from the withdrawn side: every npm advisory GitHub lists with `is_withdrawn=true`, then the OSV records marked `withdrawn` in the npm export. For each, ask every holder whether it still serves it. Then run the v0.1.0 comparison on the `vulnerable-shop` fixture's packages for the coverage lacunae.

**Deliverables:**
1. `src/parity/` with one reader per source, each returning observations, a withdrawn-side sweep, and the comparator.
2. `ledger/npm.jsonl` with chain verification on every run.
3. Probes L1, L3, L6, L9, L12, L13 and L14 as tests in their own file.
4. A terminal table of open residue, sorted by residue age, then the coverage lacunae.

**Done when:** the withdrawn sweep runs to completion with reconciled counts; each withdrawn npm advisory is marked served or not served by each holder, with an empty residue list allowed if that's what the data says; the three §2 cases come out as G1, G1u and no lacuna (with a G4 note); and each of the seven probes fails when its guard is removed.

**Where it runs:** on Mazze's Mac or a CI runner that can reach `api.osv.dev`, `api.github.com` and `storage.googleapis.com`. The sandbox this spec was written in reaches none of the first two.

**Starting it, one paste** (in the Theatre clone; it lives at `~/Projects/theatre-of-dependencies` if the workspace layout holds):

```zsh
cd ~/Projects/theatre-of-dependencies && git fetch origin && git switch docs/parity-ci-spec && claude "Read docs/specs/parity-ci_v0.1.0.md. Build milestone M1 on a new branch feat/parity-ci-m1 from main, zero dependencies like the rest of Theatre. Don't touch files changed in PR #4 or PR #6. Run npm test, mutate each of the seven probes' guards to show each test fails, then commit and open a draft PR with what you checked."
```

After it runs: the draft PR is the record; nothing else to commit by hand.

## 11. Not in scope

A hosted live feed; ecosystems beyond npm; NVD, Snyk, Socket, deps.dev; threat-landscape modeling on top of the ledger; any change to PR #4 or PR #6. Each waits until M1's ledger has run long enough to be worth modeling.

## 12. Open questions

1. **Settled 2026-12-02:** "n-1" is residue, defined in §1 in Mazze's words.
1a. **Grace window** before R1 opens: 24 hours? 7 days? It should come from observed propagation delays, so M1 records them before a threshold is fixed.
1b. **A known residue canary.** Now real: GHSA-hp3w-g68c-fv3c and GHSA-vfj7-8cjw-p6xm, withdrawn by GitHub and still served by Theatre's own fixture cache. L12 and L14 can use them. Still unconfirmed: any withdrawn advisory still served by npm itself.
1c. **Does npm's bulk endpoint ever return withdrawn GHSA ids?** Nothing in npm's docs says either way. This is M1's first real question.
2. **Answered in v0.2.1:** npm returns nothing for `sprintf-js` because GitHub withdrew the advisory on 2026-10-22. v0.2.0's guess about unpatched advisories is dropped.
3. **Answered in v0.2.1:** GitHub's record does name `braces` and is reviewed; v0.2.0's "no package" came from a misread page. Open: whether live OSV now carries `withdrawn` for both (OSV's API was unreachable from the sandbox on both days).
4. **Window W and lag threshold** for G5. Start at 24 hours?
5. **Exit codes** 4 and 5 against Theatre's existing ones.
6. **Publishing the ledger.** Every entry is public data, but a public stream of "npm doesn't report this" is disclosure-adjacent. Private until decided.
7. **Licences** for keeping raw bytes: GitHub's database is CC-BY 4.0; OSV's per-source terms weren't checked.

## 13. Touchstone pass on this spec

| Claim | Holds? |
|---|---|
| `sprintf-js` is missing from npm today | Held for 1.0.3, and correct: the advisory is withdrawn. v0.2.0 framed it as a gap; it is not one. |
| `braces` GHSA-vfj7 is unreviewed with no package | **Failed.** Raw JSON says reviewed, package `braces`, withdrawn 2026-10-23. The fetch summary was wrong. |
| Neither GitHub page shows a withdrawn notice (v0.2.0 §2) | **Failed.** Both are withdrawn in GitHub's raw records. Found by PR #9, re-checked 2026-12-03T16:44Z. |
| npm filters by version server-side | Held twice: npm's docs and two live queries. |
| The sources are not independent | Held for npm (every URL today points at GitHub). OSV drawing on GitHub is inferred from OSV carrying GHSA-keyed records (Theatre's cache does); no OSV doc on its import sources was read here. |
| The design catches its own blindness | Unproven until M1's mutation runs. |
| Residue exists among npm holders | Held for Theatre's own cache (two cases, §2). Still unknown for npm itself. |
| Theatre's offline cache can hold residue | **Held with real cases.** Fixture cache records for both advisories have `withdrawn` null and `modified` before the withdrawal; `theatre demo --offline` flags both (PR #9 evidence). Mechanism as read in `src/osv.mjs` and `src/feed.mjs`. |
| A summarizing page reader is a sound source | **Failed.** It missed two withdrawals and a review state. GitHub data is read as raw JSON from here on. |
| CVE ids on GitHub's pages | Recorded by the fetch summary only; left out of this spec on purpose. |

## Sources

- OSV schema (fields `withdrawn`, `modified`, `aliases`, `upstream`, `related`, `severity`): https://ossf.github.io/osv-schema/
- OSV data export (`gs://osv-vulnerabilities`, `modified_id.csv`, withdrawn records in `all.zip`): https://google.github.io/osv.dev/data/
- OSV API querybatch: https://google.github.io/osv.dev/post-v1-querybatch/
- GitHub REST, global security advisories (`type`, `is_withdrawn`, `modified`, `withdrawn_at`, cursor pagination): https://docs.github.com/en/rest/security-advisories/global-advisories
- GitHub advisory database repo (OSV format, CC-BY 4.0): https://github.com/github/advisory-database
- npm audit, bulk advisory endpoint: https://docs.npmjs.com/cli/v11/commands/npm-audit
- FIRST CVSS v3.1 specification, qualitative severity scale: https://www.first.org/cvss/v3.1/specification-document
- Advisory pages read (v0.2.0; misread through a fetch summary): https://github.com/advisories/GHSA-hp3w-g68c-fv3c, https://github.com/advisories/GHSA-vfj7-8cjw-p6xm
- Raw records read for v0.2.1: https://raw.githubusercontent.com/github/advisory-database/main/advisories/github-reviewed/2026/09/GHSA-hp3w-g68c-fv3c/GHSA-hp3w-g68c-fv3c.json and https://raw.githubusercontent.com/github/advisory-database/main/advisories/github-reviewed/2026/09/GHSA-vfj7-8cjw-p6xm/GHSA-vfj7-8cjw-p6xm.json (2026-12-03T16:44Z)
- Draft PR #9, `docs/writeups/evidence/2026-12-03/` (MANIFEST.md, sha256 per file)
- mazze93/touchstone, crates `touchstone-chain`, `touchstone-ledger`, `touchstone-integrity`, `touchstone-anchor` (read at commit 1f6f508, 2026-12-02)
- PR #6 body and `docs/DECISION-002-advisory-fallback.md` on `feat/advisory-fallback-npm`

## Changelog

- **0.2.1 (2026-12-03):** Correction. Both `sprintf-js` (GHSA-hp3w, 2026-10-22) and `braces` (GHSA-vfj7, 2026-10-23) were withdrawn by GitHub; v0.2.0 said no withdrawn notice, from a summarized page read. §2 rows and conclusion, §12 items 1b, 2, 3, and §13 rows rewritten; both are now R3 residue in Theatre's own cache, and npm was right. Evidence from draft PR #9, re-checked against raw JSON. v0.1.0 and v0.2.0 kept unchanged.
- **0.2.0 (2026-12-02):** "n-1" modeled two ways, per Mazze: residue over time (his definition) and coverage across sources (v0.1.0's). Residue taxonomy R1 to R4 added; v0.1.0's G kinds kept as the coverage lacunae. Probes L13 to L15. M1 starts from the withdrawn side. v0.1.0 kept unchanged.
- **0.1.0 (2026-12-02):** first draft.
