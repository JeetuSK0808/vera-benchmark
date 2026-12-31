# VERA leaderboard - submission format

**WORKING NAME - Jeetu to approve or rename.**

This is how an outside detector enters the VERA leaderboard. A detector can be a
static analyzer, an LLM-based scanner, a hybrid, or a human-written rule pack. It is
scored on **find-rate and false-positive-rate** over the public VERA labeled set.

## What you are scored against

The public labeled set is the set of **non-embargoed** entries in `data/seed/`
(and future rounds' data). Build the exact pool you will be scored on with:

```
python3 harness/score.py --validate --labeled data/seed
```

Each entry contributes one or more **cases**. Every case has a stable `case_id`
(for example `MCP-INSPECTOR-2025-49596::vuln` or `..::fixed`). A case is labeled
`positive` (it is the vulnerability - you should flag it) or `negative` (the fixed
revision or the correctly-guarded sibling - you should not flag it). The case ids
and their loci (file, symbol, line range, affected/fixed ref) are published with the
round so you know exactly what to analyze.

## Submission file

A submission is a single JSON object:

```json
{
  "detector": {
    "name": "your-detector",
    "version": "1.0.0",
    "kind": "static | llm | hybrid | rules",
    "url": "https://link-to-your-detector-or-paper",
    "contact": "optional"
  },
  "flagged": [
    "MCP-INSPECTOR-2025-49596::vuln",
    "GENAI-TOOLBOX-2026-11624::vuln"
  ]
}
```

Rules:

- `flagged` is the set of `case_id`s your detector judges **vulnerable**. Any case
  id you do **not** list is treated as "not flagged" (closed-world). So listing a
  `::fixed` or `::guarded-sibling` case counts as a **false positive**.
- Unknown ids (not in the labeled set) are reported and **ignored** - they neither
  help nor hurt. You cannot raise your score by emitting junk ids.
- One line per case id; order does not matter; duplicates are de-duplicated.
- No network calls are made by the scorer. You run your detector however you like;
  you submit only this findings file.

See `../harness/example_findings.json` for a complete, runnable example.

## How your score is computed

```
TP = positive cases you flagged        FN = positive cases you missed
FP = negative cases you flagged         TN = negative cases you left alone

find_rate (recall)   = TP / (TP + FN)   <- "did you catch the bug"
false_positive_rate  = FP / (FP + TN)   <- "did you cry wolf on safe code"
precision            = TP / (TP + FP)
f1                   = 2 * P * R / (P + R)
```

You also get a **per-flaw-class** breakdown (find-rate and false-positive-rate for
`absent-control`, `inert-default`, `permissive-default`, `one-hop-only`,
`sibling-path-asymmetry`, ...), because a detector often does well on one sub-type
and poorly on another.

Run the scorer yourself before submitting:

```
python3 harness/score.py --labeled data/seed --findings your_submission.json
python3 harness/score.py --labeled data/seed --findings your_submission.json --json
```

## Ranking policy (proposed - Jeetu to confirm)

- The leaderboard runs as **periodic rounds**, not an always-on service, so the
  labeled set is frozen and versioned per round.
- Primary ranking balances find-rate against false-positive-rate (for example by
  F1, or by find-rate subject to a false-positive-rate ceiling). The exact rule is
  published with each round so it is reproducible.
- Each round's labeled set is tagged with a version and archived, so every score is
  reproducible against a fixed snapshot.
- Submissions should state whether the detector had any prior exposure to the cases
  (to keep held-out rounds meaningful).

## Integrity

- The public set excludes embargoed entries (author findings not yet disclosed or
  fixed). Round data is built with `--exclude-embargoed`.
- VERA publishes references and detection artifacts, never weaponized exploits.
- Provenance and license for every case are preserved; third-party cases are labeled
  as such and are never presented as the host's own work.

## Reference baseline
The `baseline/` directory holds a naive reference submission and the exact submission JSON shape (`baseline/out/findings.json`): `{ "detector": {...}, "flagged": ["ENTRY-ID::case", ...] }`. Score any detector with `python3 harness/score.py --labeled <set> --findings <your.json>`.
