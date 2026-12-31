# VERA reference-baseline results (WORKING NAME - Jeetu to approve/rename)

Facts only. Regenerate with `./baseline/run.sh` (regex) and
`python3 baseline/detect_ast.py` + the scorer (AST). Numbers below are on the
rule-pack fixture set, 2026-12-27.

## Rule-pack integrity
`semgrep --test --config semgrep/ tests/` -> **21/21 all tests passed** (every
rule fires on its vulnerable fixture and stays silent on the safe one).

## Fixture labeled set
16 entries, 77 cases (40 positive / 37 negative) across three classes and the
frameworks the rule-pack covers (MCP transports, FastAPI/Flask/aiohttp/Starlette
CORS, Node ws / Python websockets, Express/Go sibling-route + inert middleware).

## Two reference baselines (both stdlib-only, no network; meant to be beaten)

| Baseline | find-rate | false-positive-rate | precision | f1 |
|---|---|---|---|---|
| `detect.py` (regex)   | 0.325 | 0.135 | 0.722 | 0.448 |
| `detect_ast.py` (AST) | 0.400 | 0.081 | 0.842 | 0.542 |

### Per class
| Class | pos/neg | regex find / fp | AST find / fp |
|---|---|---|---|
| 1-loopback-origin | 11/7  | 0.545 / 0.143 | 0.545 / 0.143 |
| 2-permissive-cors | 17/19 | 0.176 / 0.158 | 0.176 / 0.105 |
| 3-inert-control   | 12/11 | 0.333 / 0.091 | 0.583 / 0.000 |

## Reading
Both baselines are weak on the full set: they were written for the original three
patterns, so they miss the broader framework variants (permissive-cors find 0.176)
and, for the regex baseline, the comprehension-class inert/sibling cases. The AST
baseline beats the regex one overall and is markedly better on inert-control
(0.583 find / 0.000 fp) because it reasons over structure, not strings. A
find-rate-only benchmark would hide both the coverage gap and the
false-positive cost. That gap is the point of VERA.
