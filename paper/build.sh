#!/usr/bin/env bash
# Build the VERA tech report. Regenerates tables/figure/macros from the benchmark
# data first, so the PDF can never drift from the numbers. Offline.
#
#   1. paper/make_tables.py   (needs leaderboard/site/data.json; run
#                              leaderboard/build_site.py first if it is missing)
#   2. tectonic vera.tex      (preferred; falls back to pdflatex + bibtex)
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -f ../leaderboard/site/data.json ]; then
  echo "data.json missing; running leaderboard/build_site.py"
  python3 ../leaderboard/build_site.py
fi

python3 make_tables.py

if command -v tectonic >/dev/null 2>&1; then
  tectonic vera.tex
elif command -v pdflatex >/dev/null 2>&1; then
  pdflatex -interaction=nonstopmode vera.tex
  bibtex vera || true
  pdflatex -interaction=nonstopmode vera.tex
  pdflatex -interaction=nonstopmode vera.tex
else
  echo "No LaTeX engine found (tectonic or pdflatex). Install one to build vera.pdf." >&2
  exit 1
fi

echo "built vera.pdf"
