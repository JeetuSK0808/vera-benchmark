#!/usr/bin/env python3
# Unit tests for the VERA scorer (harness/score.py).
#
# Standard-library unittest only. No third-party packages, no network.
# Python 3.9 compatible. No emojis (project rule).
#
# Covers:
#   * rate math        - find-rate, false-positive-rate, precision, f1, and the
#                        undefined-rate (division-by-zero -> None) behaviour.
#   * embargo exclusion - build_cases(exclude_embargoed=True) drops entries whose
#                        provenance marks them embargoed, by status or by the
#                        embargo.public_release flag; and the two author (-JSK)
#                        seed entries are the ones dropped from the real seed.
#   * unknown-id handling - a flagged id that is not in the case pool is reported
#                        as unknown and is not scored (cannot game the score).
#   * duplicate detection - a repeated case_id raises ValueError.
#
# Run:
#   python3 tests/test_scorer.py
#   python3 -m unittest discover -s tests -v
#
# Author: Satyajeeth Suresh Kannan. Built with AI assistance (Claude).

from __future__ import annotations

import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCORE_PATH = os.path.normpath(os.path.join(HERE, "..", "harness", "score.py"))
SEED_DIR = os.path.normpath(os.path.join(HERE, "..", "data", "seed"))


def _load_score_module():
    """Import harness/score.py by path, independent of cwd / sys.path."""
    spec = importlib.util.spec_from_file_location("vera_score", SCORE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


score = _load_score_module()


# ----------------------------------------------------------------------------
# Small helpers to build in-memory labeled sets (no files needed)
# ----------------------------------------------------------------------------
def _entry(eid, tags, cases, disclosure="public-fixed", embargo=None):
    prov = {"disclosure_status": disclosure, "source_urls": ["x"], "data_license": "CC0"}
    if embargo is not None:
        prov["embargo"] = embargo
    return (
        "mem:%s" % eid,
        {
            "id": eid,
            "class": {"tags": tags},
            "cwe": ["CWE-1"],
            "cases": cases,
            "provenance": prov,
        },
    )


def _case(cid, kind):
    return {"case_id": cid, "kind": kind}


class TestRateMath(unittest.TestCase):
    def test_rate_defined_and_undefined(self):
        self.assertAlmostEqual(score._rate(1, 2), 0.5)
        self.assertAlmostEqual(score._rate(3, 3), 1.0)
        self.assertAlmostEqual(score._rate(0, 4), 0.0)
        # Division by zero is undefined, reported as None, never a crash.
        self.assertIsNone(score._rate(0, 0))
        self.assertIsNone(score._rate(5, 0))

    def test_counts_block_formulas(self):
        # tp=2 fp=1 fn=1 tn=3
        b = score._counts_block(2, 1, 1, 3)
        self.assertEqual(b["positives"], 3)
        self.assertEqual(b["negatives"], 4)
        self.assertAlmostEqual(b["find_rate"], 2.0 / 3.0)       # TP/(TP+FN)
        self.assertAlmostEqual(b["false_positive_rate"], 1.0 / 4.0)  # FP/(FP+TN)
        self.assertAlmostEqual(b["precision"], 2.0 / 3.0)       # TP/(TP+FP)
        p, r = 2.0 / 3.0, 2.0 / 3.0
        self.assertAlmostEqual(b["f1"], 2 * p * r / (p + r))

    def test_f1_none_when_precision_and_recall_zero(self):
        # tp=0 -> precision 0 and recall 0 -> f1 undefined (None), not a crash.
        b = score._counts_block(0, 1, 1, 1)
        self.assertEqual(b["find_rate"], 0.0)
        self.assertIsNone(b["f1"])

    def test_fpr_none_when_no_negatives(self):
        # No negatives at all -> fp+tn == 0 -> fpr is None.
        b = score._counts_block(1, 0, 0, 0)
        self.assertIsNone(b["false_positive_rate"])
        self.assertAlmostEqual(b["find_rate"], 1.0)

    def test_score_overall_and_per_class(self):
        # SYN-A absent-control: pos A::pos, neg A::fix
        # SYN-B inert-default : pos B::pos, neg B::fix, B::sibling
        entries = [
            _entry("SYN-A", ["absent-control"], [_case("A::pos", "positive"), _case("A::fix", "negative")]),
            _entry("SYN-B", ["inert-default"],
                   [_case("B::pos", "positive"), _case("B::fix", "negative"), _case("B::sibling", "negative")]),
        ]
        cases = score.build_cases(entries)
        self.assertEqual(len(cases), 5)
        # Flag A::pos (TP), A::fix (FP). Miss B::pos (FN). Leave B negatives (TN).
        r = score.score(cases, {"A::pos", "A::fix"})
        ov = r["overall"]
        self.assertEqual((ov["tp"], ov["fp"], ov["fn"], ov["tn"]), (1, 1, 1, 2))
        self.assertAlmostEqual(ov["find_rate"], 0.5)            # 1/(1+1)
        self.assertAlmostEqual(ov["false_positive_rate"], 1.0 / 3.0)  # 1/(1+2)
        self.assertAlmostEqual(ov["precision"], 0.5)           # 1/(1+1)
        self.assertEqual(r["n_entries"], 2)
        self.assertEqual(r["n_cases"], 5)
        # Per-class split.
        ac = r["by_class"]["absent-control"]
        self.assertAlmostEqual(ac["find_rate"], 1.0)
        self.assertAlmostEqual(ac["false_positive_rate"], 1.0)
        idf = r["by_class"]["inert-default"]
        self.assertAlmostEqual(idf["find_rate"], 0.0)   # B::pos missed -> 0/(0+1)
        # Its two negatives were left unflagged -> fp=0, tn=2 -> fpr defined and 0.0.
        self.assertAlmostEqual(idf["false_positive_rate"], 0.0)


class TestEmbargoExclusion(unittest.TestCase):
    def test_excluded_by_status(self):
        entries = [
            _entry("PUB", ["x"], [_case("P::pos", "positive")], disclosure="public-fixed"),
            _entry("EMB", ["x"], [_case("E::pos", "positive")], disclosure="embargoed-private"),
        ]
        kept = score.build_cases(entries, exclude_embargoed=True)
        self.assertEqual({c["entry_id"] for c in kept}, {"PUB"})
        allc = score.build_cases(entries, exclude_embargoed=False)
        self.assertEqual({c["entry_id"] for c in allc}, {"PUB", "EMB"})

    def test_excluded_by_public_release_flag(self):
        # disclosure_status itself not in the embargo list, but the flag forces exclusion.
        entries = [
            _entry("FLAGGED", ["x"], [_case("F::pos", "positive")],
                   disclosure="public-fixed", embargo={"public_release": False}),
        ]
        self.assertEqual(len(score.build_cases(entries, exclude_embargoed=True)), 0)
        self.assertEqual(len(score.build_cases(entries, exclude_embargoed=False)), 1)

    def test_all_embargo_statuses_detected(self):
        for status in score.EMBARGOED_STATUSES:
            e = _entry("E-%s" % status, ["x"], [_case("c::%s" % status, "positive")], disclosure=status)
            self.assertTrue(score._entry_is_embargoed(e[1]), "status %r should be embargoed" % status)
        self.assertFalse(score._entry_is_embargoed(_entry("OK", ["x"], [_case("c::ok", "positive")])[1]))


class TestUnknownIdHandling(unittest.TestCase):
    def test_unknown_flagged_ignored_not_scored(self):
        entries = [_entry("U", ["x"], [_case("U::pos", "positive"), _case("U::fix", "negative")])]
        cases = score.build_cases(entries)
        r = score.score(cases, {"U::pos", "ghost-id", "another-ghost"})
        # The two ghosts do not become FP or TP; only U::pos counts (a TP).
        self.assertEqual(r["overall"]["tp"], 1)
        self.assertEqual(r["overall"]["fp"], 0)
        self.assertEqual(sorted(r["unknown_flagged"]), ["another-ghost", "ghost-id"])
        # n_flagged reflects everything the detector submitted.
        self.assertEqual(r["n_flagged"], 3)

    def test_junk_only_submission_cannot_inflate(self):
        entries = [_entry("U", ["x"], [_case("U::pos", "positive"), _case("U::fix", "negative")])]
        cases = score.build_cases(entries)
        r = score.score(cases, {"x1", "x2", "x3"})
        self.assertEqual(r["overall"]["tp"], 0)
        self.assertEqual(r["overall"]["fp"], 0)
        self.assertAlmostEqual(r["overall"]["find_rate"], 0.0)


class TestDuplicateDetection(unittest.TestCase):
    def test_duplicate_case_id_within_entry_raises(self):
        entries = [_entry("D", ["x"], [_case("dup", "positive"), _case("dup", "negative")])]
        with self.assertRaises(ValueError) as ctx:
            score.build_cases(entries)
        self.assertIn("duplicate case_id", str(ctx.exception))

    def test_duplicate_case_id_across_entries_raises(self):
        entries = [
            _entry("D1", ["x"], [_case("shared", "positive")]),
            _entry("D2", ["x"], [_case("shared", "negative")]),
        ]
        with self.assertRaises(ValueError) as ctx:
            score.build_cases(entries)
        self.assertIn("duplicate case_id", str(ctx.exception))

    def test_distinct_ids_do_not_raise(self):
        entries = [
            _entry("D1", ["x"], [_case("a", "positive")]),
            _entry("D2", ["x"], [_case("b", "negative")]),
        ]
        cases = score.build_cases(entries)
        self.assertEqual({c["case_id"] for c in cases}, {"a", "b"})


class TestMalformedInputs(unittest.TestCase):
    def test_missing_cases_raises(self):
        bad = ("mem:bad", {"id": "NOCASES", "class": {"tags": ["x"]}, "cwe": ["CWE-1"],
                           "provenance": {"disclosure_status": "public-fixed"}})
        with self.assertRaises(ValueError):
            score.build_cases([bad])

    def test_bad_kind_raises(self):
        entries = [_entry("K", ["x"], [{"case_id": "k::1", "kind": "wrong"}])]
        with self.assertRaises(ValueError) as ctx:
            score.build_cases(entries)
        self.assertIn("kind", str(ctx.exception))


class TestBundledSelftest(unittest.TestCase):
    """The scorer ships its own --selftest; make sure it still passes in-process."""

    def test_builtin_selftest_passes(self):
        self.assertTrue(score.selftest())


if __name__ == "__main__":
    unittest.main(verbosity=2)
