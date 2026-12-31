#!/usr/bin/env python3
# Build a VERA labeled set + detector loci from the rule-pack fixtures.
# The fixtures (../../detection-rules/tests/*) carry Semgrep-style ground-truth
# annotations: "ruleid:" marks a true-positive locus, "ok:" a true-negative one.
# This turns each annotated locus into a VERA case (with kind, for the scorer)
# and a locus record (case_id + file + line, WITHOUT the kind, for the detector).
# Python 3 standard library only. No network. No emojis (project rule).
import glob
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
FIXDIR = os.path.normpath(os.path.join(HERE, "..", "..", "detection-rules", "tests"))
LABELED = os.path.join(HERE, "labeled")
LOCI = os.path.join(HERE, "loci.json")

# fixture stem -> (primary class tag, CWE list, id abbreviation)
STEM_META = {
    "loopback-missing-origin-validation": ("1-loopback-origin", ["CWE-1385", "CWE-346"], "LOOPBACK"),
    "permissive-cors-localhost":          ("2-permissive-cors", ["CWE-942", "CWE-346"], "CORS"),
    "inert-protection-control":           ("3-inert-control",   ["CWE-693", "CWE-862"], "INERT"),
    "permissive-cors-raw":                 ("2-permissive-cors", ["CWE-942", "CWE-346"], "CORSRAW"),
    "missing-ws-server-origin-validation": ("1-loopback-origin", ["CWE-1385", "CWE-346"], "WSORIGIN"),
    "inert-auth-middleware-passthrough":   ("3-inert-control",   ["CWE-693", "CWE-862"], "INERTMW"),
}
LANG_BY_EXT = {".py": "PY", ".go": "GO", ".ts": "TS", ".js": "JS"}
ANNO = re.compile(r'(?:#|//)\s*(ruleid|ok)\s*:')
COMMENT = re.compile(r'^\s*(?:#|//)')


def stem_of(fname):
    base = os.path.basename(fname)
    for ext in LANG_BY_EXT:
        if base.endswith(ext):
            return base[: -len(ext)]
    return base


def next_code_line(lines, start):
    for k in range(start, len(lines)):
        if not lines[k].strip():
            continue
        if COMMENT.match(lines[k]):
            continue
        return k
    return None


def main():
    os.makedirs(LABELED, exist_ok=True)
    for old in glob.glob(os.path.join(LABELED, "*.json")):
        os.remove(old)
    loci = []
    n_entries = n_cases = 0
    for fp in sorted(glob.glob(os.path.join(FIXDIR, "*"))):
        ext = os.path.splitext(fp)[1]
        if ext not in LANG_BY_EXT:
            continue
        stem = stem_of(fp)
        if stem not in STEM_META:
            continue
        lang = LANG_BY_EXT[ext]
        tag, cwe, abbr = STEM_META[stem]
        with open(fp, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
        entry_id = "FIX-%s-%s" % (abbr, lang)
        rel = os.path.relpath(fp, HERE)
        cases = []
        seq = 0
        for i, ln in enumerate(lines):
            m = ANNO.search(ln)
            if not m:
                continue
            j = next_code_line(lines, i + 1)
            if j is None:
                continue
            seq += 1
            case_id = "%s::C%d" % (entry_id, seq)
            cases.append({
                "case_id": case_id,
                "kind": "positive" if m.group(1) == "ruleid" else "negative",
                "locus": {"file": rel, "line": j + 1, "code": lines[j].strip()},
            })
            loci.append({"case_id": case_id, "file": rel, "line": j + 1})
        if not cases:
            continue
        entry = {
            "id": entry_id,
            "title": "Rule-pack fixture: %s (%s)" % (stem, lang),
            "class": {"tags": [tag]},
            "cwe": cwe,
            "cases": cases,
            "provenance": {
                "discovered_by": "Original minimized fixtures authored for the VERA rule-pack; NOT third-party source code.",
                "source_urls": ["local:detection-rules/tests/%s" % os.path.basename(fp)],
                "data_license": "MIT (original fixtures)",
                "disclosure_status": "synthetic-fixture",
                "added_by": "VERA baseline wiring (Satyajeeth Suresh Kannan, AI-assisted), 2026-12-27.",
            },
        }
        with open(os.path.join(LABELED, entry_id + ".json"), "w", encoding="utf-8") as fh:
            json.dump(entry, fh, indent=2)
            fh.write("\n")
        n_entries += 1
        n_cases += len(cases)
    with open(LOCI, "w", encoding="utf-8") as fh:
        json.dump(loci, fh, indent=2)
        fh.write("\n")
    print("make_labeled: %d entries, %d cases -> %s" % (n_entries, n_cases, LABELED))
    print("make_labeled: %d loci -> %s" % (len(loci), LOCI))


if __name__ == "__main__":
    main()
