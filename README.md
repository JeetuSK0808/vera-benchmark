# VERA

**WORKING NAME - Jeetu to approve or rename.**

VERA = **V**ulnerability **E**valuation for **R**eal-world **A**I-serving infrastructure.

An open benchmark and leaderboard that measures whether a vulnerability detector
can catch one specific, recurring flaw class on **real** AI model-serving and MCP
(Model Context Protocol) infrastructure code - and scores it on **both** find-rate
**and** false-positive-rate, the metric existing vulnerability benchmarks omit.

> Status: v0 spine (schema + scorer + seed data + leaderboard format). Built as a
> local scaffold. Nothing here has been published, submitted, or filed. Author:
> Satyajeeth Suresh Kannan. Assembled with AI assistance (Claude); see "AI assistance".

---

## Why this exists

The flaw class is narrow and concrete: **a security control that is present but
inert, or applied on one path but not its sibling.** In AI-serving and MCP code it
shows up as:

- an Origin / Host check that is **absent** on a network-reachable transport
  (e.g. a WebSocket upgrade that never reads `Origin`);
- a protection that **exists but is off by default** (e.g. DNS-rebinding
  protection a server must opt into);
- an allowlist that **defaults to allow-all** (`origins = *`), so it is inert;
- a check applied to the **first hop only**, escaped by a redirect;
- a control enforced on one route but **not its sibling** route.

This class is common in late-2026 AI infrastructure and it is exactly what the
author's own disclosures keep hitting. The research gap VERA targets is specific:
surveyed vulnerability benchmarks report find-rate (recall) but **not
false-positive-rate**, which is the number that decides whether a detector is
usable on real code. A detector that flags everything gets a perfect find-rate and
is worthless. VERA scores both, per flaw-class sub-type, on real fixed code and on
the correctly-guarded sibling paths.

VERA is designed so the author is the **host** of a leaderboard, not an entrant:
outside detectors (static analyzers, LLM scanners, hybrids) submit findings and are
ranked. His own detector enters as the baseline.

## What is here (the v0 spine)

```
vera-benchmark/
  README.md                      <- this file
  schema/
    entry.schema.json            <- JSON Schema for one labeled entry
  harness/
    score.py                     <- scorer (stdlib only, no network); has --selftest
    example_findings.json        <- an example detector submission over the seed
  leaderboard/
    README.md                    <- submission format for outside detectors
  data/
    seed/
      README.md                  <- provenance, licensing, and embargo policy
      mcp-inspector-cve-2025-49596.json
      mcp-typescript-sdk-cve-2025-66414.json
      genai-toolbox-cve-2026-11624.json
      author-finding-a-2026-jsk.json              (author finding; EMBARGOED)
      author-finding-b-2026-jsk.json (author finding; EMBARGOED)
```

## The data model (entries and cases)

A labeled **entry** describes one real vulnerability (see `schema/entry.schema.json`).
Each entry carries one or more labeled **cases**. A case is a single,
independently-judgeable code locus:

- `positive` - this locus **is** the vulnerability; a detector **should** flag it.
- `negative` - this locus is **not** vulnerable (the fixed revision, or the
  correctly-guarded sibling path); a detector should **not** flag it.

Negatives are what make a false-positive rate measurable. That is the whole point:
a benchmark with only positives can report find-rate but cannot distinguish a
precise detector from one that flags everything.

Each case carries the entry's flaw-class `tags`, so the scorer produces a per-class
breakdown (find-rate and false-positive-rate for `absent-control`, `inert-default`,
`permissive-default`, `one-hop-only`, `sibling-path-asymmetry`, ...).

## How scoring works

A detector submits a JSON file listing the case ids it flags (see
`leaderboard/README.md`). Scoring is closed-world over the case pool:

```
TP = positives flagged     FN = positives not flagged
FP = negatives flagged      TN = negatives not flagged

find_rate (recall, TPR) = TP / (TP + FN)
false_positive_rate     = FP / (FP + TN)
precision               = TP / (TP + FP)
f1                      = 2 * P * R / (P + R)
```

Run it:

```
# self-test (no data files needed):
python3 harness/score.py --selftest

# structurally validate the labeled set:
python3 harness/score.py --validate --labeled data/seed

# score a submission:
python3 harness/score.py --labeled data/seed --findings harness/example_findings.json

# machine-readable output, and a public-release view that drops embargoed entries:
python3 harness/score.py --labeled data/seed --findings sub.json --json
python3 harness/score.py --labeled data/seed --findings sub.json --exclude-embargoed
```

The harness is Python 3 standard library only (tested on 3.9), with no network
access.

## Seed data: provenance and integrity

The corpus is **34 labeled entries: 32 public third-party CVEs/advisories and 2
embargoed author findings** (the latter excluded from any public release, so a public
build scores 32). The public entries span the MCP-transport ecosystem (Inspector; the
Python, TypeScript, Go, Rust, and Ruby SDKs; `mark3labs/mcp-go`; Docker MCP Gateway;
genai-toolbox) and standalone AI-serving infrastructure (Ollama, vLLM, Ray, Gradio,
LiteLLM, Flowise, SillyTavern, and others). Each carries full provenance and license
fields. The complete enumeration, with per-entry target, CWE/CVE id, flaw-class tags,
and status, is in [`data/seed/README.md`](data/seed/README.md).

Integrity rules, enforced in the data and the tooling:

- The public entries are **third-party** CVEs/advisories included as reference cases.
  They are clearly marked as not the author's work. Factual metadata (CVE ids,
  versions, CWE ids, URLs) is recorded; advisory **prose is never reproduced**,
  only summarized in original words.
- The two author entries are the author's own static-source findings, credited to
  Satyajeeth Suresh Kannan.
- **Embargo:** the two author findings are prepared for coordinated disclosure with the affected vendors but **not yet reported to the vendor and not fixed.** They are
  marked `disclosure_status: embargoed-private` with `embargo.public_release: false`.
  They are present for local evaluation but **must not ship in any public release**
  until the gate (vendor fix + public advisory, or the author's explicit go-ahead)
  is met. Build public releases with `--exclude-embargoed`; the scorer honors it.
- VERA stores **detection/static artifacts and references only** - never a
  weaponized exploit.

## Licensing

- **Code** (`harness/`, `schema/`, `leaderboard/`) and the **benchmark compilation and
  labels**: Apache-2.0 (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).
- **Referenced third-party data**: governed by its own terms (CVE records are CC0 1.0
  under MITRE CVE Program terms; GHSA text is CC-BY-4.0). VERA records facts and links
  and does not redistribute third-party prose.

## AI assistance

This spine (schema, scorer, seed metadata, and docs) was assembled with AI assistance
(Claude). The two embargoed entries describe vulnerabilities the author found himself
via static source review; AI assistance was used to structure them as benchmark
entries, not to find them. Any research paper, public comment, or other prose that
will carry the author's name is to be written by the author; this repository is
engineering scaffolding and data, and all factual fields are to be re-verified by the
author before any publication, submission, or release.

## Baseline detector
A runnable reference baseline (stdlib-only) lives in `baseline/`. Run `./baseline/run.sh` to regenerate the fixture-derived labeled set, run the naive detector, and score it. It reports find-rate AND false-positive-rate per class and is meant to be beaten. See `baseline/README.md`.
