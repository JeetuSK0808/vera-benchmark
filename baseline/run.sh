#!/usr/bin/env bash
# Wire the VERA baseline detectors end to end: derive the labeled set from the
# rule-pack fixtures, run BOTH reference detectors, and score each.
#   * detect.py     - deliberately shallow regex baseline (built to be beaten).
#   * detect_ast.py - stronger baseline: stdlib `ast` for Python loci, regex
#                     fallback for the rest.
# Local and offline. No network, no target is scanned over a network.
set -euo pipefail
cd "$(dirname "$0")"

python3 make_labeled.py

echo ""
echo "===================================================================="
echo " Baseline 1/2: detect.py (regex)"
echo "===================================================================="
python3 detect.py
echo ""
python3 ../harness/score.py --labeled labeled --findings out/findings.json

echo ""
echo "===================================================================="
echo " Baseline 2/2: detect_ast.py (ast for Python, regex fallback)"
echo "===================================================================="
python3 detect_ast.py
echo ""
python3 ../harness/score.py --labeled labeled --findings out/findings_ast.json
