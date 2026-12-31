#!/usr/bin/env python3
# VERA benchmark scorer (WORKING NAME - Jeetu to approve or rename).
#
# VERA = Vulnerability Evaluation for Real-world AI-serving infrastructure.
#
# Scores a vulnerability detector against the VERA labeled set and reports BOTH
# find-rate (recall / true-positive rate) AND false-positive-rate -- the metric
# that existing vulnerability benchmarks omit -- plus a per-class breakdown.
#
# Design constraints (hard):
#   * Python 3 standard library ONLY. No third-party packages.
#   * No network access of any kind.
#   * Deterministic. A tiny built-in self-test runs with --selftest.
#
# Author: Satyajeeth Suresh Kannan. Built with AI assistance (Claude).
# No emojis anywhere by project rule.
#
# ----------------------------------------------------------------------------
# Model
# ----------------------------------------------------------------------------
# A labeled set is a set of ENTRIES (see ../schema/entry.schema.json). Each
# entry describes one real vulnerability in the flaw class and carries one or
# more labeled CASES. A case is a single, independently-judgeable code locus:
#
#   kind = "positive"  -> this locus IS the vulnerability; a detector SHOULD
#                         flag it.
#   kind = "negative"  -> this locus is NOT vulnerable (the fixed revision, or
#                         the correctly-guarded sibling path); a detector should
#                         NOT flag it.
#
# Negatives are what make a false-positive rate measurable. A benchmark with
# only positives can report a find-rate but cannot tell a precise detector from
# one that simply flags everything.
#
# A detector SUBMISSION is a JSON file listing the case ids it flags as
# vulnerable (see ../leaderboard/README.md). Scoring is closed-world over the
# case pool built from the labeled set:
#
#   TP = positive cases flagged           FN = positive cases not flagged
#   FP = negative cases flagged           TN = negative cases not flagged
#
#   find_rate (recall, TPR) = TP / (TP + FN)
#   false_positive_rate     = FP / (FP + TN)
#   precision               = TP / (TP + FP)
#   f1                      = 2 * P * R / (P + R)
#
# A flagged id that is not in the case pool is reported as "unknown" and is not
# scored (it neither helps nor hurts), so a detector cannot game the score by
# emitting junk ids.
#
# ----------------------------------------------------------------------------
# Usage
# ----------------------------------------------------------------------------
#   python3 harness/score.py --selftest
#   python3 harness/score.py --validate --labeled data/seed
#   python3 harness/score.py --labeled data/seed --findings harness/example_findings.json
#   python3 harness/score.py --labeled data/seed --findings sub.json --json
#   python3 harness/score.py --labeled data/seed --findings sub.json --exclude-embargoed
#
# Exit status: 0 on success, 1 on a usage/data error, 2 on a failed self-test.

from __future__ import annotations

import argparse
import glob
import json
import os
import sys

VALID_KINDS = ("positive", "negative")
EMBARGOED_STATUSES = ("embargoed-private", "reported-private", "public-unfixed")


# ----------------------------------------------------------------------------
# Loading
# ----------------------------------------------------------------------------
def load_entries(path):
    """Load entries from a directory of *.json files or a single JSON file.

    A single JSON file may hold one entry object (a dict with an "id") or a
    JSON array of entry objects. Returns a list of (source_name, entry) pairs.
    Raises ValueError on malformed JSON or an unexpected top-level shape.
    """
    pairs = []
    if os.path.isdir(path):
        files = sorted(glob.glob(os.path.join(path, "*.json")))
        if not files:
            raise ValueError("no *.json entry files found in directory: %s" % path)
        for fp in files:
            for entry in _read_entry_file(fp):
                pairs.append((os.path.basename(fp), entry))
    elif os.path.isfile(path):
        for entry in _read_entry_file(path):
            pairs.append((os.path.basename(path), entry))
    else:
        raise ValueError("labeled path does not exist: %s" % path)
    return pairs


def _read_entry_file(fp):
    try:
        with open(fp, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except json.JSONDecodeError as exc:
        raise ValueError("invalid JSON in %s: %s" % (fp, exc))
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    raise ValueError("entry file %s must hold an object or an array of objects" % fp)


def load_findings(path):
    """Load a detector submission. Returns (flagged_set, detector_meta)."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except json.JSONDecodeError as exc:
        raise ValueError("invalid JSON in findings file %s: %s" % (path, exc))
    if not isinstance(data, dict):
        raise ValueError("findings file must be a JSON object with a 'flagged' array")
    flagged = data.get("flagged")
    if not isinstance(flagged, list):
        raise ValueError("findings file must contain a 'flagged' array of case ids")
    flagged_set = set()
    for item in flagged:
        if not isinstance(item, str):
            raise ValueError("every entry in 'flagged' must be a string case id")
        flagged_set.add(item)
    meta = data.get("detector", {})
    if not isinstance(meta, dict):
        meta = {}
    return flagged_set, meta


# ----------------------------------------------------------------------------
# Case pool
# ----------------------------------------------------------------------------
def _entry_class_tags(entry):
    cls = entry.get("class", {})
    if isinstance(cls, dict):
        tags = cls.get("tags", [])
    else:
        tags = []
    tags = [t for t in tags if isinstance(t, str)]
    return tags


def _entry_is_embargoed(entry):
    prov = entry.get("provenance", {})
    if not isinstance(prov, dict):
        return False
    status = prov.get("disclosure_status")
    if status in EMBARGOED_STATUSES:
        return True
    embargo = prov.get("embargo", {})
    if isinstance(embargo, dict) and embargo.get("public_release") is False:
        return True
    return False


def build_cases(entry_pairs, exclude_embargoed=False):
    """Flatten entries into a list of normalized case dicts.

    Each returned case: {case_id, kind, class_tags, entry_id, source}.
    Raises ValueError on a duplicate case id or a malformed case.
    """
    cases = []
    seen = {}
    for source, entry in entry_pairs:
        entry_id = entry.get("id", "<no-id>")
        if exclude_embargoed and _entry_is_embargoed(entry):
            continue
        tags = _entry_class_tags(entry)
        entry_cases = entry.get("cases", [])
        if not isinstance(entry_cases, list) or not entry_cases:
            raise ValueError("entry %s (%s) has no 'cases' array" % (entry_id, source))
        for case in entry_cases:
            if not isinstance(case, dict):
                raise ValueError("a case in entry %s is not an object" % entry_id)
            cid = case.get("case_id")
            kind = case.get("kind")
            if not isinstance(cid, str) or not cid:
                raise ValueError("a case in entry %s is missing a string 'case_id'" % entry_id)
            if kind not in VALID_KINDS:
                raise ValueError(
                    "case %s has kind %r; expected one of %s" % (cid, kind, VALID_KINDS)
                )
            if cid in seen:
                raise ValueError(
                    "duplicate case_id %r (in %s and %s)" % (cid, seen[cid], source)
                )
            seen[cid] = source
            cases.append(
                {
                    "case_id": cid,
                    "kind": kind,
                    "class_tags": list(tags),
                    "entry_id": entry_id,
                    "source": source,
                }
            )
    return cases


# ----------------------------------------------------------------------------
# Scoring
# ----------------------------------------------------------------------------
def _rate(num, den):
    """num/den, or None when den == 0 (undefined)."""
    if den == 0:
        return None
    return num / den


def _counts_block(tp, fp, fn, tn):
    find_rate = _rate(tp, tp + fn)
    fpr = _rate(fp, fp + tn)
    precision = _rate(tp, tp + fp)
    if find_rate is None or precision is None or (precision + find_rate) == 0:
        f1 = None
    else:
        f1 = _rate(2 * precision * find_rate, precision + find_rate)
    return {
        "positives": tp + fn,
        "negatives": fp + tn,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "find_rate": find_rate,
        "false_positive_rate": fpr,
        "precision": precision,
        "f1": f1,
    }


def score(cases, flagged):
    """Compute overall and per-class metrics.

    cases: list from build_cases(). flagged: set of case ids from the detector.
    Returns a results dict (JSON-serializable).
    """
    case_ids = set(c["case_id"] for c in cases)
    unknown = sorted(flagged - case_ids)

    o_tp = o_fp = o_fn = o_tn = 0
    per_class = {}  # tag -> [tp, fp, fn, tn]

    for c in cases:
        is_flagged = c["case_id"] in flagged
        is_pos = c["kind"] == "positive"
        if is_pos and is_flagged:
            bucket = 0  # tp
        elif (not is_pos) and is_flagged:
            bucket = 1  # fp
        elif is_pos and (not is_flagged):
            bucket = 2  # fn
        else:
            bucket = 3  # tn

        if bucket == 0:
            o_tp += 1
        elif bucket == 1:
            o_fp += 1
        elif bucket == 2:
            o_fn += 1
        else:
            o_tn += 1

        for tag in (c["class_tags"] or ["<untagged>"]):
            slot = per_class.setdefault(tag, [0, 0, 0, 0])
            slot[bucket] += 1

    results = {
        "benchmark": "VERA (working name)",
        "n_entries": len(set(c["entry_id"] for c in cases)),
        "n_cases": len(cases),
        "overall": _counts_block(o_tp, o_fp, o_fn, o_tn),
        "by_class": {},
        "unknown_flagged": unknown,
        "n_flagged": len(flagged),
    }
    for tag in sorted(per_class):
        tp, fp, fn, tn = per_class[tag]
        results["by_class"][tag] = _counts_block(tp, fp, fn, tn)
    return results


# ----------------------------------------------------------------------------
# Reporting
# ----------------------------------------------------------------------------
def _fmt_rate(v):
    if v is None:
        return "  n/a"
    return "%5.3f" % v


def format_report(results, detector_meta=None):
    lines = []
    name = (detector_meta or {}).get("name", "(unnamed detector)")
    version = (detector_meta or {}).get("version", "")
    header = "VERA score for: %s %s" % (name, version)
    lines.append(header.rstrip())
    lines.append("=" * max(32, len(header)))
    lines.append(
        "labeled set: %d entries, %d cases   detector flagged: %d case(s)"
        % (results["n_entries"], results["n_cases"], results["n_flagged"])
    )
    lines.append("")

    ov = results["overall"]
    lines.append("OVERALL")
    lines.append(
        "  positives=%d negatives=%d  tp=%d fp=%d fn=%d tn=%d"
        % (ov["positives"], ov["negatives"], ov["tp"], ov["fp"], ov["fn"], ov["tn"])
    )
    lines.append("  find-rate (recall) ....... %s" % _fmt_rate(ov["find_rate"]))
    lines.append("  false-positive-rate ...... %s" % _fmt_rate(ov["false_positive_rate"]))
    lines.append("  precision ................ %s" % _fmt_rate(ov["precision"]))
    lines.append("  f1 ....................... %s" % _fmt_rate(ov["f1"]))
    lines.append("")

    lines.append("BY CLASS (find-rate / false-positive-rate)")
    col = max([len(t) for t in results["by_class"]] + [12])
    lines.append(
        "  %-*s  pos/neg   find-rate   fp-rate" % (col, "class-tag")
    )
    for tag in sorted(results["by_class"]):
        b = results["by_class"][tag]
        lines.append(
            "  %-*s  %3d/%-3d   %s       %s"
            % (
                col,
                tag,
                b["positives"],
                b["negatives"],
                _fmt_rate(b["find_rate"]),
                _fmt_rate(b["false_positive_rate"]),
            )
        )

    if results["unknown_flagged"]:
        lines.append("")
        lines.append(
            "NOTE: %d flagged id(s) not in the labeled set (ignored for scoring):"
            % len(results["unknown_flagged"])
        )
        for cid in results["unknown_flagged"]:
            lines.append("  - %s" % cid)
    return "\n".join(lines)


# ----------------------------------------------------------------------------
# Validation (lightweight; full JSON Schema check is a separate, optional step)
# ----------------------------------------------------------------------------
def validate_entries(entry_pairs):
    """Structural checks that do not need the jsonschema package.

    Returns (errors, warnings), each a list of strings.
    """
    errors = []
    warnings = []
    seen_entry_ids = {}
    seen_case_ids = {}
    for source, entry in entry_pairs:
        eid = entry.get("id")
        if not isinstance(eid, str) or not eid:
            errors.append("%s: entry missing a string 'id'" % source)
            eid = "<no-id>"
        elif eid in seen_entry_ids:
            errors.append("%s: duplicate entry id %r (also in %s)" % (source, eid, seen_entry_ids[eid]))
        else:
            seen_entry_ids[eid] = source

        if not _entry_class_tags(entry):
            errors.append("%s (%s): missing non-empty class.tags" % (eid, source))

        cwe = entry.get("cwe")
        if not isinstance(cwe, list) or not cwe:
            errors.append("%s (%s): missing non-empty 'cwe' array" % (eid, source))

        cases = entry.get("cases")
        if not isinstance(cases, list) or not cases:
            errors.append("%s (%s): missing non-empty 'cases' array" % (eid, source))
            cases = []

        n_pos = 0
        n_neg = 0
        for case in cases:
            if not isinstance(case, dict):
                errors.append("%s (%s): a case is not an object" % (eid, source))
                continue
            cid = case.get("case_id")
            if not isinstance(cid, str) or not cid:
                errors.append("%s (%s): a case missing string 'case_id'" % (eid, source))
            else:
                if cid in seen_case_ids:
                    errors.append("duplicate case_id %r (in %s and %s)" % (cid, seen_case_ids[cid], source))
                seen_case_ids[cid] = source
            if case.get("kind") not in VALID_KINDS:
                errors.append("%s (%s): case %r has invalid kind %r" % (eid, source, cid, case.get("kind")))
            elif case.get("kind") == "positive":
                n_pos += 1
            else:
                n_neg += 1

        if n_pos == 0:
            warnings.append("%s (%s): no positive case -> contributes nothing to find-rate" % (eid, source))
        if n_neg == 0:
            warnings.append("%s (%s): no negative case -> contributes nothing to false-positive-rate" % (eid, source))

        prov = entry.get("provenance")
        if not isinstance(prov, dict):
            errors.append("%s (%s): missing 'provenance' object" % (eid, source))
        else:
            if not prov.get("source_urls"):
                warnings.append("%s (%s): provenance has no source_urls" % (eid, source))
            if not prov.get("data_license"):
                warnings.append("%s (%s): provenance has no data_license" % (eid, source))
            if not prov.get("disclosure_status"):
                warnings.append("%s (%s): provenance has no disclosure_status" % (eid, source))
    return errors, warnings


# ----------------------------------------------------------------------------
# Self-test
# ----------------------------------------------------------------------------
def _synthetic_labeled():
    """A tiny in-memory labeled set with known, hand-computed scores."""
    return [
        ("synthetic", {
            "id": "SYN-A",
            "class": {"tags": ["absent-control"]},
            "cwe": ["CWE-1385"],
            "cases": [
                {"case_id": "A::pos", "kind": "positive"},
                {"case_id": "A::fix", "kind": "negative"},
            ],
            "provenance": {"disclosure_status": "public-fixed", "source_urls": ["x"], "data_license": "CC0"},
        }),
        ("synthetic", {
            "id": "SYN-B",
            "class": {"tags": ["inert-default"]},
            "cwe": ["CWE-1188"],
            "cases": [
                {"case_id": "B::pos", "kind": "positive"},
                {"case_id": "B::fix", "kind": "negative"},
                {"case_id": "B::sibling", "kind": "negative"},
            ],
            "provenance": {"disclosure_status": "public-fixed", "source_urls": ["x"], "data_license": "CC0"},
        }),
        ("synthetic", {
            "id": "SYN-C",
            "class": {"tags": ["absent-control"]},
            "cwe": ["CWE-346"],
            "cases": [
                {"case_id": "C::pos", "kind": "positive"},
                {"case_id": "C::fix", "kind": "negative"},
            ],
            "provenance": {"disclosure_status": "public-fixed", "source_urls": ["x"], "data_license": "CC0"},
        }),
    ]


def _approx(a, b, tol=1e-9):
    return a is not None and b is not None and abs(a - b) <= tol


def selftest():
    failures = []

    entries = _synthetic_labeled()
    cases = build_cases(entries)

    # Pool: positives {A::pos, B::pos, C::pos}=3 ; negatives {A::fix,B::fix,B::sibling,C::fix}=4
    if len(cases) != 7:
        failures.append("expected 7 cases, got %d" % len(cases))

    # Detector flags: 2 true positives, 2 false positives.
    flagged = {"A::pos", "C::pos", "B::fix", "C::fix"}
    r = score(cases, flagged)
    ov = r["overall"]

    checks = [
        ("overall tp", ov["tp"], 2),
        ("overall fp", ov["fp"], 2),
        ("overall fn", ov["fn"], 1),
        ("overall tn", ov["tn"], 2),
        ("overall positives", ov["positives"], 3),
        ("overall negatives", ov["negatives"], 4),
    ]
    for label, got, want in checks:
        if got != want:
            failures.append("%s: got %r want %r" % (label, got, want))

    if not _approx(ov["find_rate"], 2.0 / 3.0):
        failures.append("overall find_rate: got %r want 0.6667" % ov["find_rate"])
    if not _approx(ov["false_positive_rate"], 0.5):
        failures.append("overall fpr: got %r want 0.5" % ov["false_positive_rate"])
    if not _approx(ov["precision"], 0.5):
        failures.append("overall precision: got %r want 0.5" % ov["precision"])

    ac = r["by_class"].get("absent-control", {})
    if not _approx(ac.get("find_rate"), 1.0):
        failures.append("absent-control find_rate: got %r want 1.0" % ac.get("find_rate"))
    if not _approx(ac.get("false_positive_rate"), 0.5):
        failures.append("absent-control fpr: got %r want 0.5" % ac.get("false_positive_rate"))

    idf = r["by_class"].get("inert-default", {})
    if not _approx(idf.get("find_rate"), 0.0):
        failures.append("inert-default find_rate: got %r want 0.0" % idf.get("find_rate"))
    if not _approx(idf.get("false_positive_rate"), 0.5):
        failures.append("inert-default fpr: got %r want 0.5" % idf.get("false_positive_rate"))

    # Unknown flagged ids are ignored, not scored.
    r2 = score(cases, {"A::pos", "does-not-exist"})
    if r2["overall"]["tp"] != 1:
        failures.append("unknown-id test: tp got %r want 1" % r2["overall"]["tp"])
    if r2["unknown_flagged"] != ["does-not-exist"]:
        failures.append("unknown-id test: unknown_flagged got %r" % r2["unknown_flagged"])

    # Undefined rates: a labeled set with no negatives -> fpr is None, never a crash.
    pos_only = build_cases([entries[0]][:0] + [("synthetic", {
        "id": "SYN-D", "class": {"tags": ["x"]}, "cwe": ["CWE-1"],
        "cases": [{"case_id": "D::pos", "kind": "positive"}],
        "provenance": {"disclosure_status": "public-fixed"},
    })])
    rd = score(pos_only, set())
    if rd["overall"]["false_positive_rate"] is not None:
        failures.append("no-negatives test: fpr should be None")
    if not _approx(rd["overall"]["find_rate"], 0.0):
        failures.append("no-negatives test: find_rate should be 0.0")

    # Embargo exclusion.
    emb = [("synthetic", {
        "id": "SYN-E", "class": {"tags": ["x"]}, "cwe": ["CWE-1"],
        "cases": [{"case_id": "E::pos", "kind": "positive"}],
        "provenance": {"disclosure_status": "embargoed-private", "embargo": {"public_release": False}},
    })]
    if len(build_cases(emb, exclude_embargoed=True)) != 0:
        failures.append("embargo test: embargoed entry should be excluded")
    if len(build_cases(emb, exclude_embargoed=False)) != 1:
        failures.append("embargo test: embargoed entry should be present by default")

    # Duplicate case id must raise.
    dup = [("synthetic", {
        "id": "SYN-F", "class": {"tags": ["x"]}, "cwe": ["CWE-1"],
        "cases": [
            {"case_id": "dup", "kind": "positive"},
            {"case_id": "dup", "kind": "negative"},
        ],
        "provenance": {"disclosure_status": "public-fixed"},
    })]
    try:
        build_cases(dup)
        failures.append("duplicate-case test: expected ValueError, none raised")
    except ValueError:
        pass

    if failures:
        sys.stderr.write("selftest: FAIL\n")
        for f in failures:
            sys.stderr.write("  - %s\n" % f)
        return False

    print("selftest: PASS")
    print("  checked overall + per-class find-rate/false-positive-rate, undefined-rate")
    print("  handling, unknown-id handling, embargo exclusion, and duplicate detection.")
    return True


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(
        prog="score.py",
        description="Score a detector on the VERA benchmark (find-rate AND false-positive-rate).",
    )
    p.add_argument("--selftest", action="store_true", help="run the built-in self-test and exit")
    p.add_argument("--validate", action="store_true", help="structurally validate the labeled set and exit")
    p.add_argument("--labeled", metavar="PATH", help="labeled set: a directory of *.json entries, or one JSON file")
    p.add_argument("--findings", metavar="PATH", help="detector submission JSON (see leaderboard/README.md)")
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of a text report")
    p.add_argument(
        "--exclude-embargoed",
        action="store_true",
        help="drop entries whose provenance marks them embargoed (use when building a public release)",
    )
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)

    if args.selftest:
        return 0 if selftest() else 2

    if args.validate:
        if not args.labeled:
            sys.stderr.write("error: --validate needs --labeled PATH\n")
            return 1
        try:
            entry_pairs = load_entries(args.labeled)
            errors, warnings = validate_entries(entry_pairs)
        except ValueError as exc:
            sys.stderr.write("error: %s\n" % exc)
            return 1
        for w in warnings:
            print("warning: %s" % w)
        for e in errors:
            print("error: %s" % e)
        if errors:
            print("validate: FAIL (%d error(s), %d warning(s))" % (len(errors), len(warnings)))
            return 1
        print("validate: OK (%d entries, %d warning(s))" % (len(entry_pairs), len(warnings)))
        return 0

    if not args.labeled or not args.findings:
        sys.stderr.write("error: scoring needs both --labeled PATH and --findings PATH\n")
        sys.stderr.write("       (or use --selftest / --validate). See --help.\n")
        return 1

    try:
        entry_pairs = load_entries(args.labeled)
        cases = build_cases(entry_pairs, exclude_embargoed=args.exclude_embargoed)
        flagged, meta = load_findings(args.findings)
    except ValueError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 1

    results = score(cases, flagged)
    if args.exclude_embargoed:
        results["note"] = "embargoed entries excluded"
    if args.json:
        if meta:
            results["detector"] = meta
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        print(format_report(results, meta))
    return 0


if __name__ == "__main__":
    sys.exit(main())
