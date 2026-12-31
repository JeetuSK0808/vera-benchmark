# VERA baseline detector (reference submission)

WORKING NAME - Jeetu to approve or rename.

A deliberately shallow, stdlib-only, no-network baseline for the three VERA flaw
classes. It is built to be BEATEN: it exists so the leaderboard has a reference
floor and so the benchmark can demonstrate, concretely, why a find-rate alone is
misleading.

## Run it
    ./run.sh
`run.sh` derives the labeled set, runs BOTH baseline detectors, and scores each.
Equivalently, for the regex baseline:

    python3 make_labeled.py && python3 detect.py && \
      python3 ../harness/score.py --labeled labeled --findings out/findings.json

and for the stronger AST baseline:

    python3 make_labeled.py && python3 detect_ast.py && \
      python3 ../harness/score.py --labeled labeled --findings out/findings_ast.json

## What the pieces are
- `make_labeled.py` - derives a VERA labeled set from the rule-pack fixtures
  (`../../detection-rules/tests/*`). Those fixtures carry Semgrep-style
  ground-truth annotations (`ruleid:` = positive locus, `ok:` = negative locus);
  this script turns each into a VERA case (with `kind`, for the scorer) and a
  locus record (case id + file + line, WITHOUT the kind, for the detector).
- `detect.py` - the naive baseline. It sees only the loci (not the kinds), runs
  shallow pattern heuristics over a small code window at each locus, and emits a
  VERA submission (`out/findings.json`).
- `detect_ast.py` - a stronger second baseline. For Python loci it parses with
  the stdlib `ast` module and classifies constructs structurally; for non-Python
  loci it falls back to `detect.py`'s regex heuristics. Emits
  `out/findings_ast.json` in the same submission shape. Stdlib-only, no network.
- `labeled/` - the generated labeled set (regenerated each run).
- `loci.json` - the detector's view (loci only).

## Result on the seed fixture set (2026-12-27)
    labeled set: 9 entries, 37 cases   flagged: 18
    OVERALL   find-rate 0.684   false-positive-rate 0.278   precision 0.722   f1 0.703
      1-loopback-origin   6 pos / 5 neg   find 1.000   fp 0.200
      2-permissive-cors   5 pos / 6 neg   find 0.600   fp 0.500
      3-inert-control     8 pos / 7 neg   find 0.500   fp 0.143

Reading: the baseline nails the loud, syntactic class (loopback origin: find
1.000) but its recall falls on the comprehension-class (inert / sibling-route:
0.500) and it over-flags elsewhere (permissive-cors fp 0.500). A find-rate-only
benchmark would not surface either failure. That gap is the point of VERA.

## Second baseline: AST detector (`detect_ast.py`)

`detect_ast.py` is a stronger reference submission. For Python loci it parses the
file with the standard-library `ast` module and classifies each construct
structurally instead of by substring; for non-Python loci (Go, TypeScript) it
falls back to the exact `detect.py` regex heuristics (imported, not copied).
Structure lets it read the nuances the regex cannot: a permissive-CORS add is
flagged only when the origin is a wildcard AND credentials are enabled; an inert
auth guard is flagged whether it is a constant return or a pure no-op, while a
guard that actually validates is left alone; an auth/api-key middleware is
flagged when a credential is hardwired to None.

Result on the same 9-entry, 37-case fixture set (2026-12-27):

    labeled set: 9 entries, 37 cases   flagged: 19
    OVERALL   find-rate 0.842   false-positive-rate 0.167   precision 0.842   f1 0.842
      1-loopback-origin   6 pos / 5 neg   find 1.000   fp 0.200
      2-permissive-cors   5 pos / 6 neg   find 0.600   fp 0.333
      3-inert-control     8 pos / 7 neg   find 0.875   fp 0.000

### The two baselines side by side

    detector             find-rate  fp-rate  precision   f1    flagged
    detect.py (regex)      0.684     0.278     0.722    0.703    18
    detect_ast.py (ast)    0.842     0.167     0.842    0.842    19

The AST detector beats the regex floor on every overall metric. On the Python
loci it drops 2 false positives the regex raised - `FIX-CORS-PY::C4` (wildcard
origin but `allow_credentials=False`, a safe case) and `FIX-INERT-PY::C3` (a guard
that really validates but contains the words `return True`) - and adds 3 true
positives the regex missed - `FIX-INERT-PY::C2` (a no-op `pass` guard), `::C5` and
`::C6` (middleware installed with a `None` credential). Recall on the
comprehension-class `3-inert-control` rises from 0.500 to 0.875 with its
false-positive-rate falling to 0.000, and `2-permissive-cors` fp-rate drops from
0.500 to 0.333. The remaining misses are all in Go/TypeScript, where both
baselines share the same regex and neither has a parser - exactly the gap a real
multi-language detector (the Semgrep rule-pack, a CodeQL query, or an LLM scanner)
is meant to close, and which the benchmark now quantifies.

## Honest notes
- The heuristics are intentionally crude; this is a floor, not a contribution.
- The detector does not read the ground-truth `kind`; it decides from code only.
- Everything here is local and offline. No target was scanned over a network and
  no exploit is included.
