<!-- DRAFT SCAFFOLD - Satyajeeth Suresh Kannan reviews every factual field before any public release. -->

# Datasheet - VERA benchmark seed data

**WORKING NAME "VERA" - Jeetu (Satyajeeth Suresh Kannan) to approve or rename.**

This datasheet documents the VERA labeled data set, following the structure of
*Datasheets for Datasets* (Gebru et al., CACM 2021; arXiv:1803.09010,
https://arxiv.org/abs/1803.09010). It is a living document assembled with AI
assistance (Claude); the maintainer re-verifies every factual field before any
publication, upload, or submission.

- **Data set:** VERA seed (`data/seed/`), v0 spine.
- **As of:** 2026-12-31.
- **Counts:** 34 entries, 67 cases (34 positive, 33 negative). Of these, 32 public
  third-party entries (64 cases: 32 positive, 32 negative) and 2 embargoed author
  entries (3 cases: 2 positive, 1 negative). The public-release view
  (`--exclude-embargoed`) is the 32-entry / 64-case subset, spanning 25 vendors and
  7 ecosystems (cargo, github, go, maven, npm, pypi, rubygems). Each CVE/GHSA id in
  the 2026-12-28 expansion was independently confirmed to resolve via the OSV API.
- **Maintainer / author:** Satyajeeth Suresh Kannan.

---

## Motivation

**For what purpose was the data set created?** To measure whether a vulnerability
detector can catch one specific, recurring flaw class on real AI model-serving
and MCP (Model Context Protocol) infrastructure code, scored on **both** find-rate
(recall) and **false-positive-rate**. Surveyed vulnerability benchmarks report
find-rate but not false-positive-rate, yet false-positive-rate is the number that
decides whether a detector is usable on real code: a detector that flags
everything gets a perfect find-rate and is worthless. VERA pairs each positive
locus with negatives (the fixed revision, and/or the correctly-guarded sibling
path) so a false-positive-rate is measurable, per flaw-class sub-type.

**The flaw class** is narrow and concrete: a security control that is present but
inert, absent, or applied on one path but not its sibling. In AI-serving and MCP
code it recurs as a missing Origin/Host check on a network-reachable transport, a
protection that is off by default, an allowlist that defaults to allow-all, a
check applied to the first hop only (escaped by a redirect), or a control enforced
on one route but not its sibling.

**Who created it and for whom?** Assembled by Satyajeeth Suresh Kannan, with AI
assistance (Claude) for structuring and metadata gathering, as an open benchmark
for the security-detection community. The author is designed to be the **host** of
the leaderboard, not an entrant; his own detector enters only as a baseline.

**Who funded it?** No external funding. Built as a local scaffold on the author's
own machine at no cost.

---

## Composition

**What does each instance represent?** Two levels:

- An **entry** is one real vulnerability in the flaw class, with factual metadata
  (ids, versions, commits, CWE), provenance, and references.
- A **case** is one independently-judgeable code locus inside an entry, labeled
  `positive` (the locus is the vulnerability; a detector should flag it) or
  `negative` (the fixed revision or a correctly-guarded sibling; a detector should
  not flag it). Cases are the scored unit.

**How many instances are there?** 34 entries / 67 cases (see Counts above). Class
sub-tag coverage across the full set: `loopback-transport` 28, `absent-control`
17, `permissive-default` 11, `sibling-path-asymmetry` 8, `inert-default` 6,
`one-hop-only` 1 (an entry can carry several tags, so these sum to more than 34).
The corpus spans MCP SDKs and servers (Python, TypeScript, Go x2, Rust, Ruby,
Java, Docker gateway, and several individual MCP servers), inference servers and
model gateways (SGLang, vLLM, Ray, Ollama, Jan), agent and RAG frameworks
(Langflow, PraisonAI, LightRAG), LLM web UIs (Open WebUI, lollms-webui), and ML
notebook/experiment servers (Jupyter, MLflow) - documenting how the same missing
or inert Origin/Host/CORS control recurs across independent implementations.

**Is it a sample or the full population?** A curated seed, not a census. Entries
were chosen to cover each flaw-class sub-type with several independent public
examples per class so that per-class rates become measurable rather than
anecdotal. It is not a random or exhaustive sample of all such CVEs.

**What data does each instance contain?** Per the schema (`schema/entry.schema.json`):
`id`, `title`, an original-words `summary`, `class.tags`, `cwe`, `target`
(name/ecosystem/url/kind/vendor), `affected` and `fixed` version/commit ranges,
`cases` (each with `case_id`, `kind`, `locus` = ref + file/symbol/line +
description, an optional `minimized_repro` **reference**, and a `rationale`),
`references`, and a `provenance` block. **No raw third-party source code and no
advisory prose are stored** - only facts, links, file/line loci, and original
summaries.

**Are there labels?** Yes: `kind` (positive/negative) is the ground-truth label,
plus the flaw-class `tags` that drive the per-class breakdown. The baseline rule-
pack fixtures use a Semgrep-style ground-truth convention (`ruleid:` = positive
locus, `ok:` = negative locus); `baseline/make_labeled.py` turns those into cases.

**Is any information missing?** Some source line references (especially for public
third-party cases read from advisories rather than a pinned local checkout) are
**approximate and flagged for author verification before publication**. The two
embargoed author entries have no `fixed`/negative case yet because the
vulnerabilities are unfixed.

**Does the data contain confidential or sensitive content?** Yes - two entries are
the author's own unfixed findings under embargo (see Embargo policy). They are
present for local evaluation only and must be excluded from any public release.
The data set contains **no personal data** and **no exploit code**.

---

## Collection process

**How was the data acquired?**

- **Public entries (9):** assembled from public vulnerability records - NVD, GitHub
  Security Advisories, OSV, RustSec, and VulnCheck - and verified by web search on
  2026-12-27 (CVE is public and fixed; fix version plus commit or PR recorded).
  These are **public disclosures, NOT author findings**; each
  `provenance.discovered_by` says so and credits the public reporter where known.
- **Author entries (2):** the author's own **static source review of public code**
  (no code executed, no live server probed). Loci are recorded by reading the
  published source at a pinned commit.

**Who collected it and over what time frame?** Satyajeeth Suresh Kannan, with AI
assistance (Claude) for metadata gathering and structuring, in late 2026 (seed
dated 2026-12-27).

**Ethical / integrity review.** Integrity rules are enforced in the data and the
tooling: third-party findings are never relabeled as the author's; a behaviour the
author independently reached but that was already published (genai-toolbox,
CVE-2026-11624) is recorded as a public reference case only; advisory prose is
summarized, never copied; and no exploit is stored. Author findings that are not
yet reported-and-fixed are embargoed rather than published.

---

## Preprocessing / cleaning / labeling

**What preprocessing was done?** Each entry is hand-authored as one JSON file
conforming to the schema. Facts are transcribed from public records; prose is
rewritten in original words. For the baseline, `baseline/make_labeled.py`
mechanically derives a labeled set and a detector-facing loci file from the
annotated rule-pack fixtures, preserving the `ruleid:`/`ok:` ground-truth
convention.

**Is the raw source saved?** The data set stores **references** (URLs, PRs,
advisories, local report paths) rather than copies of third-party source or prose.
Public source remains under its upstream license at the linked location.

**Is the labeling software available?** Yes, and it is stdlib-only with no network:
`harness/score.py` (scorer + structural validator + self-test),
`harness/validate_schema.py` (JSON Schema conformance checker + self-test),
`baseline/make_labeled.py` (fixture -> labeled set), and `tests/test_scorer.py`
(unit tests).

---

## Uses

**What is the data set for?** Benchmarking vulnerability detectors (static
analyzers, LLM scanners, hybrids) on the VERA flaw class, reporting find-rate AND
false-positive-rate per class. A detector submits the case ids it flags; the
scorer compares against the ground-truth labels.

**What should it not be used for?**

- It is **not** a complete or representative census of AI-infrastructure
  vulnerabilities; absolute rates on this seed do not generalize to all code.
- It must **not** be used to attack any system. It ships no exploit; the loci are
  for detector evaluation only.
- The embargoed author entries must **not** be used in any public release,
  leaderboard round, or paper artifact until their embargo gate is met.

**What could affect future uses?** Fix versions, commits, and loci for public
cases are to be author-verified before any publication; treat approximate loci as
provisional until then.

---

## Distribution

**How and when will it be distributed?** Nothing here has been published,
submitted, or filed. The v0 spine is a local scaffold. Any public release is built
with `--exclude-embargoed` so only the 9 public entries ship; the 2 embargoed
author entries are held back.

**Under what license?** Proposed (maintainer to confirm): code under a permissive
OSS license (MIT or Apache-2.0); the benchmark compilation and labels under
CC-BY-4.0 with per-entry provenance preserved. Referenced third-party records keep
their own terms: CVE records are CC0 1.0 under MITRE CVE Program terms
(https://www.cve.org/); GitHub Security Advisory text is CC-BY-4.0. VERA records
facts and links and does not redistribute third-party prose.

---

## Maintenance

**Who maintains it?** Satyajeeth Suresh Kannan.

**How will it be updated?** New entries are added as JSON files that must pass
`validate_schema.py` and the scorer's structural validation. When an embargoed
author finding is disclosed and fixed, its entry is updated (status ->
`public-fixed`, real `fixed` metadata filled, a `fixed` negative case added,
`embargo.public_release` -> `true`, public `source_urls` recorded).

**Embargo lifecycle.** Embargoed entries are gated on "vendor fix + public
advisory, OR the author's explicit go-ahead." Until then they are local-only and
excluded from public builds by the tooling.

**How to contribute / report issues?** See `CONTRIBUTING.md` (schema, provenance,
embargo, author-verify loci, and the no-exploit rule).

---

## Limitations (summary)

- **Small, curated seed.** Per-class cell counts are small; rates are indicative,
  not statistically powered.
- **Approximate loci.** Some third-party source line references are approximate and
  await author verification.
- **Single flaw class.** By design, VERA scores one narrow class; it is not a
  general vulnerability benchmark.
- **Embargo dependency.** Two entries cannot ship publicly yet; the public view is
  the 9-entry subset.
- **AI-assisted assembly.** Metadata and structure were drafted with AI assistance;
  all factual fields are to be re-verified by the author before publication.

---

Maintainer: Satyajeeth Suresh Kannan. Assembled with AI assistance (Claude);
reviewed and owned by the author. No emojis by project rule.
