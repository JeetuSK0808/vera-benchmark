<!-- DRAFT SCAFFOLD - Satyajeeth Suresh Kannan authors/reviews before any public release. -->

# Contributing to the VERA benchmark

**WORKING NAME "VERA" - Jeetu (Satyajeeth Suresh Kannan) to approve or rename.**

VERA is an open benchmark and leaderboard that measures whether a vulnerability
detector can catch one specific, recurring flaw class on real AI model-serving
and MCP (Model Context Protocol) infrastructure code, and scores it on **both**
find-rate and false-positive-rate. This guide explains how to add a labeled
entry and the rules every contribution must follow.

> This guide is a draft scaffold assembled with AI assistance (Claude). The
> maintainer (Satyajeeth Suresh Kannan) finalizes governance items flagged
> **[MAINTAINER TODO]** before accepting outside contributions or publishing.

---

## 1. The non-negotiable rules

### 1.1 No exploits. Detection and reference artifacts only.

This is a **defensive** project. The data set stores, for each vulnerability:
facts (ids, versions, commits, CWE), links to public records, file/line loci,
and a short original-words summary. It does **not** store, and will not accept:

- weaponized exploits or working proof-of-concept attack payloads;
- scripts intended to attack, probe, or reach a live third-party system;
- copied third-party source code or copied advisory prose.

A `minimized_repro` field is a **reference** (a path, PR, advisory, or report),
never an executable exploit. If you cannot describe a case without shipping
attack code, it does not belong here.

### 1.2 Stdlib-only, no network, deterministic (for the tooling)

Everything under `harness/` and `baseline/` must be **Python 3 standard library
only** (tested on 3.9), with **no network access** and deterministic behaviour.
Each tool carries a `--selftest`. Do not add a third-party dependency to the
harness or baseline. (Entries themselves are plain JSON data and have no runtime.)

### 1.3 No emojis anywhere

Project rule: no emojis in code, data, commits, PRs, or docs.

### 1.4 Integrity: never relabel another party's finding

Third-party public CVEs are included as reference cases and are marked as such.
Never record a third-party disclosure as an author finding. If you independently
reach a behaviour that turns out to be already published, dedup first and record
it as a public reference case, never as your own.

---

## 2. How to add an entry

An **entry** is one JSON file describing one real vulnerability in the flaw
class (a security control that is absent, inert, permissive-by-default, applied
to one hop only, or enforced on one sibling path but not the other). Put it in
`data/seed/` (or your own labeled directory) as a single JSON object.

### Step 1 - Conform to the schema

Every entry must validate against `schema/entry.schema.json`. The required
top-level fields are: `id`, `title`, `class`, `cwe`, `target`, `affected`,
`cases`, `provenance`. Conventions:

- `id` is stable, uppercase, and unique. **Author findings end in `-JSK`**
  (the maintainer's initials) to distinguish them from third-party public cases.
- `class.tags` uses the controlled vocabulary: `absent-control`,
  `inert-default`, `permissive-default`, `sibling-path-asymmetry`,
  `one-hop-only`, `loopback-transport` (extend only when a genuinely new
  sub-type appears, and document it).
- `cwe` is one or more `CWE-<n>` ids, most specific first.

Check it:

```
python3 harness/validate_schema.py --data data/seed            # whole set
python3 harness/validate_schema.py --data data/seed/your-entry.json
```

`validate_schema.py` is a stdlib-only JSON Schema subset checker (it implements
exactly the keywords the schema uses: `type`, `required`, `properties`,
`additionalProperties`, `enum`, `pattern`, `items`, `minItems`, `minLength`,
`format:uri`). It reports the JSON path of every violation.

### Step 2 - Write the cases (positives AND negatives)

Each entry carries one or more `cases`. A case is a single,
independently-judgeable code locus:

- `kind: "positive"` - this locus **is** the vulnerability; a detector **should**
  flag it.
- `kind: "negative"` - this locus is **not** vulnerable (the fixed revision, or
  the correctly-guarded sibling path); a detector should **not** flag it.

**Include negatives.** Negatives are what make a false-positive rate measurable
and are the whole point of VERA. A fixed entry should carry at least the fixed
revision as a negative; a sibling-path-asymmetry entry should carry the guarded
sibling as a negative. `case_id` convention: `<entry-id>::<local>`, globally
unique within a labeled set (the scorer rejects duplicates).

### Step 3 - Fill the provenance block

`provenance` is required and must record:

- `discovered_by` - for author findings, `Satyajeeth Suresh Kannan`; for
  third-party CVEs, the credited reporter or
  `Third-party public disclosure (see source_urls). NOT an author finding.`
- `source` and `source_urls` - where the facts come from (NVD, GHSA, OSV,
  RustSec, vendor advisory, or the author's local finding report). At least one
  URL.
- `data_license` - the terms of the referenced data. For public CVEs:
  `CVE Record: CC0 1.0 (MITRE CVE Program terms); GHSA text: CC-BY-4.0;
  summarized, not reproduced.`
- `added_by` - who assembled the entry and how, **including AI-assistance
  disclosure** (see section 4).
- `disclosure_status` - one of `public-fixed`, `public-unfixed`,
  `reported-private`, `embargoed-private`.

**Summarize, never paste.** Write `summary` and case descriptions in your own
words. Do not copy advisory text.

**Verify public CVEs before adding.** Confirm by web search that the CVE is
public **and** fixed, and record the fix version plus a fix commit or PR in
`fixed`. Note the verification date in `provenance.notes`.

### Step 4 - Flag approximate loci for author verification

If a source line reference is approximate (common for third-party cases read
from advisories rather than from a pinned local checkout), say so in the entry
(for example in `ai_assistance` or `provenance.notes`:
`Source line references are approximate and must be author-verified before
publication.`). The maintainer re-verifies every factual field - fix versions,
commits, CWE ids, and loci - before any publication, upload, or submission.

---

## 3. Embargo policy (author findings not yet disclosed)

An author finding that has **not** been reported to the vendor and fixed is a
private 0-day. Publishing its vulnerable locus would be a premature release.
Such an entry must be marked:

```json
"disclosure_status": "embargoed-private",
"embargo": {
  "public_release": false,
  "reason": "...prepared for coordinated disclosure; not yet reported or fixed.",
  "gate": "vendor fix + public advisory, OR author's explicit go-ahead"
}
```

Rules:

- Embargoed entries may be used for **local** evaluation (the default scorer run
  includes them).
- They **must not** appear in any public dataset release, leaderboard round,
  paper artifact, or upload until the gate is met.
- Build any public release with `--exclude-embargoed`; both the scorer and any
  release tooling honour it:
  ```
  python3 harness/score.py --labeled data/seed --findings sub.json --exclude-embargoed
  ```
- The two current embargoed author entries are `AUTHOR-FINDING-A-2026-JSK` and
  `AUTHOR-FINDING-B-2026-JSK`. **Do not edit, publish, or un-embargo
  them** without the maintainer's explicit go-ahead.

When a finding is disclosed and fixed: set `disclosure_status` to `public-fixed`,
fill `fixed` with the real version/commit/advisory, add a `fixed` negative case,
flip `embargo.public_release` to `true`, and record the public `source_urls`.

---

## 4. Disclose AI assistance

If an AI assistant helped produce a contribution (entry metadata, rule patterns,
fixtures, code, or docs), say so once, plainly, in the pull request description
and in the entry's `added_by` / `ai_assistance` fields. One sentence is enough,
for example:

> Parts of this contribution were drafted with AI assistance and then reviewed,
> tested, and edited by me. I take responsibility for the content.

State the core fact and do not drop it: who or what drafted the material, and
that you reviewed and own it. The vulnerability in an author entry is identified
by the author via static source review; AI assistance is used to structure the
entry, not to find the flaw, and the entry should say so.

---

## 5. The baseline rule-pack fixtures (ground-truth convention)

The runnable baseline in `baseline/` derives a labeled set from the rule-pack
fixtures under `detection-rules/tests/`. Those fixtures carry **Semgrep-style
ground-truth annotations**, and `baseline/make_labeled.py` depends on this exact
convention:

- a comment `ruleid:` on the line **above** a code line marks that code line as a
  **positive** (true-positive) locus;
- a comment `ok:` marks the next code line as a **negative** (true-negative)
  locus.

If you add or edit a fixture, keep this convention (comment marker, then the code
line it refers to on the next non-comment, non-blank line). Do not change the
marker strings; `make_labeled.py` turns each annotated locus into a VERA case
(with `kind`, for the scorer) and a locus record (without `kind`, for the
detector). Regenerate and re-score with:

```
./baseline/run.sh
```

---

## 6. Validate and test before you submit

Run all of these; they are stdlib-only and need no network:

```
# schema conformance of the data
python3 harness/validate_schema.py --selftest
python3 harness/validate_schema.py --data data/seed

# scorer self-test and structural validation
python3 harness/score.py --selftest
python3 harness/score.py --validate --labeled data/seed

# scorer unit tests
python3 tests/test_scorer.py
# or: python3 -m unittest discover -s tests -v
```

A contribution is ready when `validate_schema.py` reports `RESULT: OK`, both
self-tests print `PASS`, and the unit tests report `OK`.

---

## 7. Legal

- **Code** (`harness/`, `schema/`, `baseline/`, `tests/`): a permissive OSS
  license such as MIT or Apache-2.0 **[MAINTAINER TODO: add `LICENSE`]**.
- **Benchmark compilation / labels**: CC-BY-4.0, per-entry provenance preserved.
- **Referenced third-party data**: governed by its own terms (CVE records are
  CC0 1.0 under MITRE CVE Program terms; GHSA text is CC-BY-4.0). VERA records
  facts and links and does not redistribute third-party prose.
- **Sign-off is human-only.** If the project adopts the
  [Developer Certificate of Origin](https://developercertificate.org/), every
  commit's `Signed-off-by` line must be a real person. Never add a
  `Signed-off-by` line for an AI assistant or bot, and do not sign a
  copyright-assignment CLA you have not read. **[MAINTAINER TODO: confirm the
  contribution-licensing mechanism before accepting outside PRs.]**

---

Maintainer: Satyajeeth Suresh Kannan. This scaffold was assembled with AI
assistance (Claude); all governance and factual fields are to be reviewed by the
maintainer before any public release.
