---
title: "The withdrawn advisories my own tools kept serving: December write-up outline"
kind: writeup-outline
version: 0.1.0
status: outline for Mazze's edit; unpublished
date: 2026-12-03
author: Mazze LeCzzare Frazer
drafted_with: Claude (Claude Duet task thread), touchstone and prose-touchstone passes
program: December lighthouse, AI security research, one published write-up a month
builds_on:
  - docs/specs/parity-ci_v0.2.0.md (PR #7, branch docs/parity-ci-spec, head c13f9d0, read 2026-12-03)
  - PR #6 (v0.3.0, merged 2026-12-02), docs/DECISION-002-advisory-fallback.md
evidence: docs/writeups/evidence/2026-12-03/ (raw bytes, sha256 in MANIFEST.md)
tags: [theatre-of-dependencies, parity-ci, residue, withdrawn-advisories, ghsa, osv, npm, agent-reliability, writeup, outline]
---

# The withdrawn advisories my own tools kept serving

**Outline v0.1.0 · 2026-12-03 · for edit, not for publication**

## 0. What changed since the spec (read this first)

The spec in PR #7 says GitHub's pages for the `sprintf-js` and `braces` advisories carry **no withdrawn notice**, and builds its §2 table and §13 touchstone on that. A recheck on 2026-12-03 shows **both were withdrawn by GitHub in October**:

| Advisory | Withdrawn (GitHub) | Reason GitHub gives | Seen in |
|---|---|---|---|
| GHSA-hp3w-g68c-fv3c, `sprintf-js` `<= 1.1.3` | 2026-10-22T19:21:04Z | "it is the responsibility of an application to handle exceptions appropriately" | `github/advisory-database` raw JSON (`withdrawn` field); GitHub advisory page as crawled by Exa (banner "This advisory was withdrawn on Oct 22, 2026") |
| GHSA-vfj7-8cjw-p6xm, `braces` `<= 3.0.3` | 2026-10-23T12:53:02Z | "it's not a practically exploitable vulnerability" | same two places; the record is GitHub-reviewed (2026-10-02) with `braces` as its package |

So the PR #6 "gaps" were not registry gaps. npm's bulk endpoint returning nothing for these two is what a source that honours withdrawals should do. The stale party was **Theatre's own bundled cache**, and then **the reading tool the spec was written with**. That flips the story.

PR #7's v0.2.0 should not merge as written. It needs a v0.2.1 beside it that corrects §2, §5's examples, §12 Q2–Q3 and §13. Not done here: this outline only records the correction.

## 1. Working title options

1. *The withdrawn advisories my own tools kept serving*
2. *Residue: where a withdrawn vulnerability goes to keep working*
3. *n − 1: the advisory that was withdrawn and stayed*

## 2. Thesis (one line, for Mazze to rewrite)

A withdrawn advisory keeps steering decisions wherever a copy of it outlives the withdrawal, and the first places it hides are the caches you own, including the AI tools you read the web through.

## 3. Sections

### 3.1 Cold open: the demo that flags two non-vulnerabilities
- Run `theatre demo` (v0.3.0, offline, bundled `vulnerable-shop` fixture). It prints `braces 3.0.3 ✕ no fix HIGH` and flags `sprintf-js 1.0.3`.
- Both advisories were withdrawn by GitHub six weeks earlier, one as "not a practically exploitable vulnerability".
- Claim status: **checked 2026-12-03**, output excerpt kept (`theatre-demo-offline_v0.3.0_excerpt.txt`).

### 3.2 How the gap appeared (PR #6)
- OSV unreachable → fallback to npm's bulk endpoint → disagreement with the October cache on three packages.
- Reading at the time: npm is missing advisories.
- Claim status: **from PR #6 and the spec**, not re-run today beyond the demo.

### 3.3 The first reading, and why it was wrong
- Spec v0.2.0 read GitHub's pages through a summarizing fetch tool: `sprintf-js` "GitHub Reviewed, no withdrawn notice, updated Oct 5"; `braces` "Unreviewed, no package listed, updated Sep 18".
- Same tool, same pages, 2026-12-03: same answer, "None appears on the page."
- Exa's crawl of the same URLs and GitHub's own repo both show the withdrawal.
- The dates the summarizing tool reported match each record **before** its withdrawal (and, for `braces`, before its Oct 2 review). Inference, not shown: the tool read a stale copy of the page rather than inventing a notice's absence. Either way the agent wrote the opposite of the source into a spec.
- Claim status: **checked** (three readings kept as notes; tool behavior cause **unverified**).

### 3.4 Residue, defined in Mazze's words
- Quote the n − 1 definition from spec v0.2.0 §1 (Mazze, 2026-12-02): advisories "that were withdrawn, which before were part of n reported, and still remain".
- Map today's cases onto the spec's kinds: Theatre's fixture cache is **R3 CACHED**; the fetch tool behaves like R3 in the agent's reading layer; the spec itself carried the residue forward in prose.
- Claim status: **definition quoted**; the R3 mapping is **this outline's reading**, for Mazze to accept or reject.

### 3.5 Why the cache kept them
- The fixture cache records (modified 2026-10-02 and 2026-10-06) carry no `withdrawn` field; they predate the withdrawals.
- `src/feed.mjs:19` drops a record only if `withdrawn` is set, so the online path honours withdrawals once it refetches.
- `src/osv.mjs:96` reuses a cached record in offline mode whatever its age; online it refetches when OSV reports a newer `modified`.
- Claim status: **read in code 2026-12-03**. Online refetch behavior **not exercised live** (OSV unreachable from the sandbox).

### 3.6 What npm got right, and what that does not prove
- npm bulk today returns nothing for `sprintf-js` 1.0.3 / 1.1.3 and `braces` 3.0.3; returns GHSA-mrwp-f3q8-3g9p for `follow-redirects` 1.16.1.
- That is consistent with npm honouring withdrawals. It does not show npm ever served these two (G2v unknown), nor how fast it dropped them.
- Claim status: **checked live** (request and reply kept).

### 3.7 The third case: `follow-redirects`
- Not residue and not a gap: published 2026-10-30, after the cache snapshot (G5 lag against a stale cache).
- Spec's G4 note (npm labels `high` with CVSS 3.1 5.9) needs revisiting: GitHub's own record also says HIGH and carries a CVSS v4 vector beside the 3.1 one. The label likely follows v4. **Unverified**: v4 score not computed here.

### 3.8 What this means for agents doing security work (lighthouse angle)
- An agent's reading layer is a holder in the residue sense: it can serve a withdrawn state with confidence.
- Parity CI's L14 ("Parity CI's own inputs hold residue") should widen to the agent's own fetch path: every observation states which reader produced it, and a summarized page never opens or closes a lacuna on its own.
- Proposed probe for the spec: two independent readers per page (raw structured source plus rendered page), disagreement fails loud.

### 3.9 Close: the break is the record
- The cache, the summary and the spec each broke in a place that left a trace: hashes, timestamps, quoted text. That trace is what let the correction happen a day later.

## 4. Claims ledger

| # | Claim | Source | Checked | Status |
|---|---|---|---|---|
| C1 | GHSA-hp3w withdrawn 2026-10-22 | `github/advisory-database` raw JSON (main), Exa crawl of github.com/advisories page | 2026-12-03 ~00:11Z | **held** (2 readers agree) |
| C2 | GHSA-vfj7 withdrawn 2026-10-23, reviewed, package `braces` | same | 2026-12-03 | **held** (2 readers agree) |
| C3 | Theatre v0.3.0 demo flags both as live | `theatre demo --offline`, local run | 2026-12-03 00:13Z | **held** |
| C4 | Fixture cache records lack `withdrawn`, modified before the withdrawal | `fixtures/vulnerable-shop/.osv-cache/v/*.json` at c2f2362 | 2026-12-03 | **held** |
| C5 | npm bulk returns nothing for the two, returns mrwp for follow-redirects | live POST, reply sha256 in MANIFEST | 2026-12-03 00:13Z | **held** for the versions asked |
| C6 | The summarizing fetch tool reported no withdrawal, twice | spec v0.2.0 §2 (Dec 2); this session (Dec 3) | 2026-12-03 | **held** as an observation |
| C7 | It read a stale copy of the page | dates it reported match pre-withdrawal state | none | **inferred, unverified** |
| C8 | OSV's live API marks both withdrawn | none | not reachable (proxy 403 on api.osv.dev) | **unchecked** |
| C9 | GitHub REST `/advisories` agrees | none | not reachable (session scope) | **unchecked**; the repo JSON stands in |
| C10 | npm ever served these two | none | no history available | **unknown** |
| C11 | follow-redirects HIGH label follows CVSS v4 | GitHub record holds both vectors | v4 score not computed | **unverified** |
| C12 | Online Theatre drops them after refetch | code reading of feed.mjs / osv.mjs | not run live | **unverified** |

## 5. Touchstone pass

**Verdict:** the outline's central claim (two withdrawn advisories still served by Theatre's bundled cache) **held** under two independent readers plus a live run. The spec's earlier claim (no withdrawn notice) **did not hold**.

- Boundaries ranked: (1) the verifier's own blind spot, i.e. the reading tool, probed by a second reader; (2) environment, offline vs online, read in code, not run; (3) composition, whether the demo really uses the stale records, probed by running it.
- What broke: the spec's evidence chain rested on one summarizing reader. Nothing in the spec required a second reader for a page-level claim.
- Perimeter, not checked: OSV live; GitHub REST; NVD/CVE status of CVE-2026-97058 and CVE-2026-93687; other packages in the fixture cache that may also hold withdrawn records (only these two were looked at); whether other scanners still serve them.

## 6. Before publishing (Mazze's calls)

1. **Is any of this a disclosure matter?** The registries behaved; the stale copies are Theatre's own and the fetch tool's. The fetch-tool behavior concerns a vendor's product. Whether to name it, or report it to the vendor first, is his call.
2. **Fix Theatre before writing about it?** A v0.3.1 that marks the two fixture records withdrawn (or refreshes the fixture) and a test for L14 would let the piece end on a fix. Not done here.
3. **Spec v0.2.1** correcting PR #7 before it merges.
4. **Sweep the rest of the fixture cache** for other withdrawn records, so the piece can say "two of N" with N measured. Needs OSV's export or the advisory-database repo; one paste on his Mac (below).
5. prose-touchstone on the full draft; facts re-verified against C1–C12 on the day it ships.

**One paste on his Mac** (Theatre clone, expected at `~/Projects/theatre-of-dependencies`):

```zsh
cd ~/Projects/theatre-of-dependencies && git fetch origin && git switch docs/writeup-2026-12-residue-outline && claude "Read docs/writeups/2026-12_residue-in-the-instrument_outline_v0.1.0.md. For every vuln record in fixtures/vulnerable-shop/.osv-cache/v/, fetch https://api.osv.dev/v1/vulns/<id> and record whether OSV now sets withdrawn. Write the results to docs/writeups/evidence/2026-12-03/osv-sweep.json with observed_at and sha256 of each reply, update claim C8 and the perimeter in a new outline v0.1.1 beside v0.1.0, commit, and push to this branch."
```

After it runs: the new commit on the branch is the record; nothing to commit by hand.

## 7. Sample lines (passed prose-touchstone, for voice only)

- The demo flags `braces` as high severity with no fix. GitHub withdrew that advisory on October 23 and said why: it isn't practically exploitable.
- npm returned nothing for both packages, and I read that as npm missing them. npm was the one source that had kept up.
- The page I read through a summarizing tool said there was no withdrawal notice. The page itself opens with the word "Withdrawn."

## 8. Open framing question (settled earlier, kept for the record)

"Lacuna map of n − 1": Mazze settled this on 2026-12-02 as **residue** (withdrawn advisories still served), with the coverage reading also modeled (spec v0.2.0 §1). Today's cases are residue, which makes his definition the spine of the piece.

## Sources

- https://github.com/advisories/GHSA-hp3w-g68c-fv3c and https://github.com/advisories/GHSA-vfj7-8cjw-p6xm (read 2026-12-03 through two readers)
- `github/advisory-database`, `advisories/github-reviewed/2026/09/…` and `2026/10/GHSA-mrwp-f3q8-3g9p` (raw JSON, CC-BY 4.0, copies in evidence/)
- npm bulk advisory endpoint, `POST https://registry.npmjs.org/-/npm/v1/security/advisories/bulk`
- Theatre of Dependencies v0.3.0 at c2f2362: `src/feed.mjs`, `src/osv.mjs`, fixture cache
- Spec: `docs/specs/parity-ci_v0.2.0.md` on PR #7

## Changelog

- **0.1.0 (2026-12-03):** first outline. Recheck found both "gaps" were October withdrawals; story reframed from registry gaps to residue in Theatre's cache and the agent's reading layer.

## prose-touchstone record

| Claim | Probe | Result |
|---|---|---|
| No em-dashes in prose | regex for the em-dash character, probe tested on a known dash | 1 found in title, 4 as empty table cells; replaced. 0 left |
| No "not X, but Y" / "isn't X. It's Y" molds | regex across comma and period joins, tested on both forms | 0 |
| No "the way X when Y" mold | regex, tested on a known instance | 0 |
| No "not X, not Y" triads | regex | 1 in front matter; reworded. 0 left |
| Sample-line facts match C1–C5 | read against evidence files | held |

Not checked: tics nobody has named yet; voice match to Mazze's published essays (the draft is his to write).
