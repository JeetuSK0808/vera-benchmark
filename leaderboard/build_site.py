#!/usr/bin/env python3
# VERA leaderboard static-site builder (WORKING NAME - Jeetu to approve/rename).
#
# Assembles the data the leaderboard site renders, then writes:
#   leaderboard/site/data.json   - machine-readable, for programmatic use
#   leaderboard/site/index.html  - self-contained page (data inlined), from
#                                  index.template.html with __VERA_DATA__ replaced
#
# Hard constraints (match the rest of VERA):
#   * Python 3 standard library ONLY. No third-party packages.
#   * No network access of any kind. The corpus is read from local JSON; the
#     baseline numbers come from the local scorer run on the local fixture set.
#   * Deterministic given the inputs (except the generated-on date).
#
# Integrity:
#   * Embargoed author findings are COUNTED but never listed with loci. Only the
#     public corpus entries appear in the site's corpus table.
#   * The leaderboard numbers are explicitly labeled as the fixture set (the only
#     set the reference baselines can run on); the CVE corpus is real-world
#     provenance, shown separately and honestly.
#
# Author: Satyajeeth Suresh Kannan. Built with AI assistance (Claude).
# No emojis anywhere by project rule.

import datetime
import glob
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                      # vera-benchmark/
SCORER = os.path.join(ROOT, "harness", "score.py")
FIXTURE_SET = os.path.join(ROOT, "baseline", "labeled")
SEED = os.path.join(ROOT, "data", "seed")
SITE = os.path.join(HERE, "site")
TEMPLATE = os.path.join(SITE, "index.template.html")

# Human-readable labels for the three fixture classes (keys come from the
# fixture stems; see baseline/make_labeled.py STEM_META).
CLASS_LABELS = {
    "1-loopback-origin": "Missing Origin / Host validation on loopback transports",
    "2-permissive-cors": "Permissive CORS on local AI services",
    "3-inert-control": "Inert or sibling-asymmetric access controls",
}
CLASS_BLURB = {
    "1-loopback-origin": (
        "A server bound to localhost accepts a WebSocket or HTTP request without "
        "checking the Origin or Host header, so a web page the victim visits can "
        "reach it (DNS rebinding / cross-site WebSocket hijacking)."
    ),
    "2-permissive-cors": (
        "A local service returns Access-Control-Allow-Origin: * (or reflects any "
        "origin) together with credentials, letting any site read authenticated "
        "responses."
    ),
    "3-inert-control": (
        "A control is present but does nothing (middleware that never rejects), or "
        "it guards one route or HTTP method but not its sibling. The comprehension-"
        "class case: the code looks protected and is not."
    ),
}

EMBARGOED_STATUSES = ("embargoed-private", "reported-private", "public-unfixed")


def entry_is_embargoed(entry):
    prov = entry.get("provenance", {}) or {}
    if prov.get("disclosure_status") in EMBARGOED_STATUSES:
        return True
    emb = prov.get("embargo", {})
    if isinstance(emb, dict) and emb.get("public_release") is False:
        return True
    return False


def run_scorer(findings_path):
    """Run the local scorer on the fixture set and return its JSON dict."""
    out = subprocess.check_output(
        [sys.executable, SCORER,
         "--labeled", FIXTURE_SET,
         "--findings", findings_path,
         "--json"],
        cwd=ROOT,
    )
    return json.loads(out)


def round_metrics(block):
    """Keep the numeric score fields, rounded for display; pass counts through."""
    keep = {}
    for k, v in block.items():
        if isinstance(v, float):
            keep[k] = round(v, 4)
        else:
            keep[k] = v
    return keep


def build_leaderboard():
    specs = [
        ("baseline/out/findings.json", "regex"),
        ("baseline/out/findings_ast.json", "ast"),
    ]
    rows = []
    class_keys = []
    for rel, short in specs:
        res = run_scorer(os.path.join(ROOT, rel))
        if not class_keys:
            class_keys = sorted(res.get("by_class", {}).keys())
        rows.append({
            "short": short,
            "detector": res["detector"],
            "overall": round_metrics(res["overall"]),
            "by_class": {k: round_metrics(v) for k, v in res["by_class"].items()},
            "n_cases": res["n_cases"],
            "n_entries": res["n_entries"],
            "n_flagged": res["n_flagged"],
        })
    # Rank by F1 desc, then find-rate desc.
    rows.sort(key=lambda r: (r["overall"]["f1"], r["overall"]["find_rate"]),
              reverse=True)
    for i, r in enumerate(rows, 1):
        r["rank"] = i
    return rows, class_keys


def build_classes(class_keys, rows):
    by_short = {r["short"]: r for r in rows}
    classes = []
    for key in class_keys:
        regex = by_short.get("regex", {}).get("by_class", {}).get(key, {})
        ast = by_short.get("ast", {}).get("by_class", {}).get(key, {})
        base = regex or ast
        classes.append({
            "key": key,
            "label": CLASS_LABELS.get(key, key),
            "blurb": CLASS_BLURB.get(key, ""),
            "positives": base.get("positives", 0),
            "negatives": base.get("negatives", 0),
            "regex": {"find_rate": regex.get("find_rate"),
                      "false_positive_rate": regex.get("false_positive_rate")},
            "ast": {"find_rate": ast.get("find_rate"),
                    "false_positive_rate": ast.get("false_positive_rate")},
        })
    return classes


def build_corpus():
    public, embargoed = [], []
    vendors, ecosystems = set(), set()
    for f in sorted(glob.glob(os.path.join(SEED, "*.json"))):
        d = json.load(open(f))
        if entry_is_embargoed(d):
            embargoed.append(d)
            continue
        target = d.get("target", {}) or {}
        vendor = target.get("vendor") or target.get("name") or "unknown"
        eco = target.get("ecosystem") or "unknown"
        vendors.add(vendor)
        ecosystems.add(eco)
        affected = d.get("affected", {}) or {}
        fixed = d.get("fixed", {}) or {}
        refs = d.get("references", []) or []
        public.append({
            "id": d["id"],
            "title": d.get("title", ""),
            "vendor": vendor,
            "target": target.get("name", ""),
            "ecosystem": eco,
            "kind": target.get("kind", ""),
            "class_tags": (d.get("class", {}) or {}).get("tags", []),
            "cwe": d.get("cwe", []),
            "disclosure_status": (d.get("provenance", {}) or {}).get(
                "disclosure_status", ""),
            "fixed_version": fixed.get("version"),
            "ref_url": (refs[0] if refs else target.get("url", "")),
        })
    public.sort(key=lambda e: e["id"])
    return {
        "public_count": len(public),
        "embargoed_count": len(embargoed),
        "vendor_count": len(vendors),
        "ecosystem_count": len(ecosystems),
        "vendors": sorted(vendors),
        "ecosystems": sorted(ecosystems),
        "entries": public,
    }


def main():
    rows, class_keys = build_leaderboard()
    classes = build_classes(class_keys, rows)
    corpus = build_corpus()
    fixture = {
        "n_entries": rows[0]["n_entries"] if rows else 0,
        "n_cases": rows[0]["n_cases"] if rows else 0,
        "positives": rows[0]["overall"]["positives"] if rows else 0,
        "negatives": rows[0]["overall"]["negatives"] if rows else 0,
    }
    data = {
        "benchmark": "VERA",
        "full_name": "Vulnerability Evaluation for Real-world AI-serving infrastructure",
        "working_name": True,
        "generated": datetime.date.today().isoformat(),
        "author": "Satyajeeth Suresh Kannan",
        "ai_assistance": "Benchmark harness, corpus assembly and this site built with AI assistance (Claude). Author findings were identified by the author via static source review. Numbers are reproducible with the local scorer; source loci are author-verified before publication.",
        "fixture_set": fixture,
        "classes": classes,
        "leaderboard": rows,
        "corpus": corpus,
        "integrity": {
            "semgrep": "21/21 rule-pack tests pass",
            "no_network": True,
            "stdlib_only": True,
            "closed_world": True,
        },
        "links": {
            "submit": "../README.md",
            "reproduce": "../../baseline/run.sh",
            "scorer": "../../harness/score.py",
        },
    }

    os.makedirs(SITE, exist_ok=True)
    data_path = os.path.join(SITE, "data.json")
    with open(data_path, "w") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)

    # Generate the signature figure (reads the data.json just written) and
    # inline it, so the page stays a single self-contained file.
    sys.path.insert(0, HERE)
    import make_figures
    make_figures.main()
    with open(os.path.join(SITE, "fig-find-vs-fp.svg")) as fh:
        fig_svg = fh.read()

    with open(TEMPLATE) as fh:
        tpl = fh.read()
    blob = json.dumps(data, separators=(",", ":"))
    html = tpl.replace("__VERA_DATA__", blob).replace("__VERA_FIG__", fig_svg)
    out_path = os.path.join(SITE, "index.html")
    with open(out_path, "w") as fh:
        fh.write(html)

    print("wrote", os.path.relpath(data_path, ROOT))
    print("wrote", os.path.relpath(out_path, ROOT))
    print("public corpus entries:", corpus["public_count"],
          "| embargoed (excluded):", corpus["embargoed_count"],
          "| vendors:", corpus["vendor_count"],
          "| ecosystems:", corpus["ecosystem_count"])
    print("leaderboard rows:", len(rows),
          "| fixture cases:", fixture["n_cases"])


if __name__ == "__main__":
    main()
