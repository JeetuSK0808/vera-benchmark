#!/usr/bin/env python3
# VERA real-target harness (stdlib only, no network inside Python, opt-in clone).
#
# Author: Satyajeeth Suresh Kannan. Built with AI assistance (Claude).
# No emojis anywhere by project rule.
#
# ============================================================================
# WHAT THIS IS, AND THE SAFETY MODEL (read before running)
# ============================================================================
# score.py scores a detector against the VERA labeled set when someone has
# ALREADY run their detector and produced a findings.json. This harness closes
# the loop for the real-CVE corpus: it lets anyone who opts in reproduce a
# detector submission end to end, against the real third-party source the public
# entries point at, instead of hand-building the findings file.
#
# Given the labeled set and a caller-provided detector command, for each
# NON-EMBARGOED entry it:
#   1. clones entry.target.url into an ISOLATED, caller-provided workdir;
#   2. checks out the AFFECTED (vulnerable) revision and, when one is known, the
#      FIXED revision, into separate per-entry subdirectories;
#   3. runs the caller's detector command against each checkout (the detector
#      reads files on disk; it is the only thing that "looks at" the code);
#   4. maps the detector's reported findings back to the entry's labeled cases
#      by file path and (when given) line range;
#   5. writes a VERA findings.json that score.py can consume directly, plus a
#      detailed, auditable run report.
#
# Safety properties this harness is built to guarantee:
#   * OPT-IN. With no --allow-clone flag it does a DRY RUN only: it resolves and
#     prints the exact plan (what it would clone, at which ref, and the exact git
#     and detector commands) and touches no network and no disk outside an
#     optional plan file. Cloning only ever happens behind --allow-clone.
#   * CLONE, NEVER EXECUTE. The harness runs `git clone/checkout` and the
#     caller's DETECTOR command. It never builds, installs, imports, or runs the
#     cloned third-party code. git runs with hooks disabled, LFS smudge skipped,
#     and terminal auth prompts off, so a checkout cannot run repo-side code or
#     block on credentials.
#   * ISOLATED. Clones go only under the caller-provided --workdir, one
#     subdirectory per entry; the harness refuses paths that escape it.
#   * EMBARGO-SAFE. Entries whose provenance is embargoed/unfixed/reported-private
#     (the same rule score.py uses, which covers the two author findings
#     author-finding-a-* and author-finding-b-*) are SKIPPED entirely: never resolved, never
#     cloned, never scored. There is deliberately no flag to include them.
#   * NO EXPLOITS. This harness clones source and runs a static detector. It
#     generates no exploit and no proof-of-concept.
#
# The detector itself is whatever the caller passes (e.g. a Semgrep invocation).
# The caller is responsible for the detector's own behavior; the harness only
# feeds it a directory of already-checked-out files and parses its output.
#
# Python 3 standard library only (tested target: 3.9). The only network action is
# the external `git clone`, which is gated behind --allow-clone.
# ============================================================================

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections import namedtuple
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))

# ----------------------------------------------------------------------------
# Reuse score.py as the single source of truth for loading + embargo semantics.
# score.py is a sibling module in this directory; running this file puts that
# directory on sys.path[0], so a plain import finds it. Fall back to a local
# mirror only if the import is somehow unavailable, so the two never silently
# diverge in the common case.
# ----------------------------------------------------------------------------
if HERE not in sys.path:
    sys.path.insert(0, HERE)
try:
    import score as _score  # type: ignore

    load_entries = _score.load_entries
    EMBARGOED_STATUSES = _score.EMBARGOED_STATUSES
    _entry_is_embargoed = _score._entry_is_embargoed
except Exception:  # pragma: no cover - defensive fallback only
    EMBARGOED_STATUSES = ("embargoed-private", "reported-private", "public-unfixed")

    def _read_entry_file(fp):
        with open(fp, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return [data]
        raise ValueError("entry file %s must hold an object or an array" % fp)

    def load_entries(path):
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

    def _entry_is_embargoed(entry):
        prov = entry.get("provenance", {})
        if not isinstance(prov, dict):
            return False
        if prov.get("disclosure_status") in EMBARGOED_STATUSES:
            return True
        embargo = prov.get("embargo", {})
        if isinstance(embargo, dict) and embargo.get("public_release") is False:
            return True
        return False


# ----------------------------------------------------------------------------
# Small value types and constants
# ----------------------------------------------------------------------------
Hit = namedtuple("Hit", ["path", "start", "end"])  # path relative to a checkout
Ref = namedtuple("Ref", ["value", "kind", "source"])  # kind: "sha" | "tag"

CODE_EXTS = (
    ".py", ".pyi", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs",
    ".rb", ".java", ".kt", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".cs",
    ".php", ".scala", ".swift", ".m", ".mm",
)
SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
BARE_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+){0,3}[a-zA-Z0-9.\-]*$")
# "main @ cd28951 (2026-12-26)" -> cd28951
TRAILING_SHA_RE = re.compile(r"@\s*([0-9a-fA-F]{7,40})")
# .../releases/tag/0.14.0  or  .../tree/v1.2.3
URL_TAG_RE = re.compile(r"/(?:releases/tag|tree)/([^/#?]+)")

DEFAULT_LINE_TOL = 5


# ----------------------------------------------------------------------------
# Generic helpers
# ----------------------------------------------------------------------------
def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def sha_match(a, b):
    """True if two hex strings are the same commit at the shorter length."""
    if not a or not b:
        return False
    a = a.strip().lower()
    b = b.strip().lower()
    if not (SHA_RE.match(a) and SHA_RE.match(b)):
        return False
    return a.startswith(b) or b.startswith(a)


def safe_component(name):
    """Turn an entry id into a safe single path component for a workdir subdir."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(name)).strip("._-")
    return cleaned or "entry"


def within(root, path):
    """True if abspath(path) is inside abspath(root)."""
    root_abs = os.path.abspath(root)
    path_abs = os.path.abspath(path)
    return path_abs == root_abs or path_abs.startswith(root_abs + os.sep)


# ----------------------------------------------------------------------------
# Locus classification: how concrete is a case's file reference?
# ----------------------------------------------------------------------------
def classify_locus_path(raw):
    """Return (candidate, kind) for a locus file 'path'.

    The public entries sometimes encode a human description inside the path, e.g.
    "internal/server (HTTP/CORS setup)". We take the token before the first
    space/paren as the candidate and classify it:
      kind == "file" -> looks like a concrete source file (has a code extension);
                        enables precise file (+line) matching.
      kind == "dir"  -> looks like a directory (has a path separator, no ext);
                        only usable with --coarse-dir-match.
      kind == "desc" -> descriptive only; not auto-mappable (author must supply a
                        concrete file path and line range before this case can be
                        scored against a real checkout).
    """
    if not raw:
        return ("", "desc")
    candidate = str(raw).strip()
    # cut at the first space or opening paren (description boundary)
    for sep in (" (", "\t", " -", " "):
        idx = candidate.find(sep)
        if idx > 0:
            candidate = candidate[:idx]
            break
    candidate = candidate.strip().strip("()").replace("\\", "/")
    while candidate.startswith("./"):
        candidate = candidate[2:]
    if not candidate:
        return ("", "desc")
    lower = candidate.lower()
    if lower.endswith(CODE_EXTS):
        return (candidate, "file")
    if "/" in candidate and " " not in candidate:
        return (candidate, "dir")
    return (candidate, "desc")


def parse_line_range(raw):
    """Parse a locus 'lines' value like '92' or '113-122' or '1019,1118-1120'.

    Returns (lo, hi) spanning every referenced line, or None if not parseable.
    """
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    nums = []
    for chunk in re.split(r"[,\s]+", s):
        chunk = chunk.strip()
        if not chunk:
            continue
        m = re.match(r"^(\d+)(?:-(\d+))?$", chunk)
        if not m:
            continue
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        nums.extend([lo, hi])
    if not nums:
        return None
    return (min(nums), max(nums))


def case_loci(case):
    """Extract a case's loci as a list of dicts:
       {raw, candidate, kind, lines}  (one per locus.files[] entry)."""
    out = []
    locus = case.get("locus", {}) if isinstance(case, dict) else {}
    for f in locus.get("files", []) or []:
        if not isinstance(f, dict):
            continue
        raw = f.get("path", "")
        candidate, kind = classify_locus_path(raw)
        out.append(
            {
                "raw": raw,
                "candidate": candidate,
                "kind": kind,
                "lines": parse_line_range(f.get("lines")),
            }
        )
    return out


# ----------------------------------------------------------------------------
# Ref resolution: which revision do we clone for the affected / fixed side?
# ----------------------------------------------------------------------------
def resolve_affected_ref(entry):
    """Return (Ref | None, reason). Priority: pinned commit, then a tag parsed
    from affected.ref_url, then a bare version, then a trailing '@ <sha>'."""
    affected = entry.get("affected", {}) or {}
    commit = affected.get("commit")
    if isinstance(commit, str) and SHA_RE.match(commit.strip()):
        return (Ref(commit.strip(), "sha", "affected.commit"), None)
    ref_url = affected.get("ref_url") or ""
    m = URL_TAG_RE.search(ref_url)
    if m:
        return (Ref(m.group(1), "tag", "affected.ref_url"), None)
    versions = (affected.get("versions") or "").strip()
    m2 = TRAILING_SHA_RE.search(versions)
    if m2:
        return (Ref(m2.group(1), "sha", "affected.versions (trailing @sha)"), None)
    if versions and BARE_VERSION_RE.match(versions):
        return (Ref(versions, "tag", "affected.versions"), None)
    return (
        None,
        "no checkout-able affected ref (affected.commit is null and "
        "affected.versions %r is a range/placeholder); add affected.commit "
        "(the last vulnerable commit) or a release tag to make the positive "
        "cases runnable" % versions,
    )


def resolve_fixed_ref(entry):
    """Return (Ref | None, reason). Priority: fixed.commit, then fixed.version."""
    fixed = entry.get("fixed") or {}
    if not isinstance(fixed, dict):
        return (None, "no 'fixed' block")
    commit = fixed.get("commit")
    if isinstance(commit, str) and SHA_RE.match(commit.strip()):
        return (Ref(commit.strip(), "sha", "fixed.commit"), None)
    version = fixed.get("version")
    if isinstance(version, str) and version.strip() and BARE_VERSION_RE.match(version.strip()):
        return (Ref(version.strip(), "tag", "fixed.version"), None)
    return (None, "no checkout-able fixed ref (fixed.commit and fixed.version are empty)")


def tag_candidates(ref):
    """Git tag/ref values to try, most-likely first. Tags may carry a 'v' prefix."""
    if ref is None:
        return []
    if ref.kind == "sha":
        return [ref.value]
    v = ref.value
    cands = [v]
    if v.startswith("v"):
        cands.append(v[1:])
    else:
        cands.append("v" + v)
    # de-dup, preserve order
    seen = set()
    out = []
    for c in cands:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def classify_case_side(case, aff_ref, fix_ref):
    """Decide whether a case's locus should be read on the affected or fixed
    checkout. Returns (side, how) where side in {"affected","fixed"} and how
    explains the decision. Matches locus.ref against the resolved refs first,
    then falls back to the case kind (positive->affected, negative->fixed)."""
    locus = case.get("locus", {}) if isinstance(case, dict) else {}
    ref = (locus.get("ref") or "").strip()
    kind = case.get("kind")

    def ref_matches(target_ref):
        if target_ref is None or not ref:
            return False
        if target_ref.kind == "sha" and sha_match(ref, target_ref.value):
            return True
        # tag / version string equality (tolerating a leading 'v')
        a = ref.lstrip("vV")
        b = target_ref.value.lstrip("vV")
        return ref == target_ref.value or a == b

    if ref_matches(aff_ref):
        return ("affected", "locus.ref matches affected ref")
    if ref_matches(fix_ref):
        return ("fixed", "locus.ref matches fixed ref")
    if kind == "positive":
        return ("affected", "fallback by kind (positive -> affected revision)")
    return ("fixed", "fallback by kind (negative -> fixed revision)")


# ----------------------------------------------------------------------------
# Detector command assembly and output parsing
# ----------------------------------------------------------------------------
def build_detector_argv(template, checkout_dir, output_file):
    """Fill {checkout} / {output} placeholders in the caller's detector command.

    If the template contains no {checkout}, the checkout dir is appended as the
    final argument (convenient for tools like semgrep that take a scan path
    positionally). Returns (argv, uses_output_file)."""
    toks = shlex.split(template)
    has_checkout = any("{checkout}" in t for t in toks)
    uses_output = any("{output}" in t for t in toks)
    argv = []
    for t in toks:
        t = t.replace("{checkout}", checkout_dir)
        if output_file is not None:
            t = t.replace("{output}", output_file)
        argv.append(t)
    if not has_checkout:
        argv.append(checkout_dir)
    return argv, uses_output


def _collect_simple(obj, hits):
    if not isinstance(obj, dict):
        return
    path = obj.get("path") or obj.get("file") or obj.get("filename")
    if not path:
        return
    start = obj.get("line")
    if start is None:
        start = obj.get("start_line")
    if start is None and isinstance(obj.get("start"), dict):
        start = obj["start"].get("line")
    end = obj.get("end_line")
    if end is None and isinstance(obj.get("end"), dict):
        end = obj["end"].get("line")
    hits.append(Hit(str(path), _int(start), _int(end)))


def parse_detector_output(text):
    """Parse a detector's JSON output into a list of Hit(path,start,end).

    Understood shapes (tried in order):
      * Semgrep JSON:  {"results": [{"path","start":{"line"},"end":{"line"}}]}
      * SARIF:         {"runs":[{"results":[{"locations":[{"physicalLocation":
                       {"artifactLocation":{"uri"},"region":{"startLine",...}}}]}]}]}
      * VERA-simple:   {"findings":[{"path","line"|"start_line"|"start.line"}]}
                       or a bare JSON array of such objects
      * JSON Lines:    one such object per line
    Unrecognized shapes yield no hits (reported, never guessed)."""
    text = (text or "").strip()
    hits = []
    if not text:
        return hits
    try:
        data = json.loads(text)
    except ValueError:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            _collect_simple(obj, hits)
        return hits

    if isinstance(data, dict) and isinstance(data.get("results"), list) and "runs" not in data:
        for r in data["results"]:
            if not isinstance(r, dict):
                continue
            p = r.get("path")
            if not p:
                continue
            start = (r.get("start") or {}).get("line") if isinstance(r.get("start"), dict) else r.get("start")
            end = (r.get("end") or {}).get("line") if isinstance(r.get("end"), dict) else r.get("end")
            hits.append(Hit(str(p), _int(start), _int(end)))
        return hits

    if isinstance(data, dict) and isinstance(data.get("runs"), list):
        for run in data["runs"]:
            if not isinstance(run, dict):
                continue
            for res in run.get("results") or []:
                if not isinstance(res, dict):
                    continue
                for loc in res.get("locations") or []:
                    phys = (loc or {}).get("physicalLocation") or {}
                    uri = (phys.get("artifactLocation") or {}).get("uri")
                    region = phys.get("region") or {}
                    if uri:
                        hits.append(Hit(str(uri), _int(region.get("startLine")), _int(region.get("endLine"))))
        return hits

    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        for f in data["findings"]:
            _collect_simple(f, hits)
        return hits

    if isinstance(data, list):
        for f in data:
            _collect_simple(f, hits)
        return hits

    return hits


def normalize_hit_path(path, checkout_dir):
    """Make a detector hit path relative to the checkout root (posix style)."""
    p = str(path).replace("\\", "/")
    cd = os.path.abspath(checkout_dir).replace("\\", "/").rstrip("/") + "/"
    ap = os.path.abspath(path).replace("\\", "/")
    if ap.startswith(cd):
        rel = ap[len(cd):]
    else:
        rel = p
    while rel.startswith("./"):
        rel = rel[2:]
    return rel


def _same_file(hit_rel, locus_path):
    h = hit_rel.strip("/")
    l = locus_path.strip("/")
    if not h or not l:
        return False
    return h == l or h.endswith("/" + l) or l.endswith("/" + h)


def _under_dir(hit_rel, locus_dir):
    h = hit_rel.strip("/")
    d = locus_dir.strip("/")
    if not d:
        return False
    return h == d or h.startswith(d + "/")


def hit_matches_locus(hit, checkout_dir, locus, tol, coarse_dir):
    """True if a detector Hit falls within a case locus (file + optional lines)."""
    rel = normalize_hit_path(hit.path, checkout_dir)
    kind = locus["kind"]
    cand = locus["candidate"]
    if kind == "file":
        if not _same_file(rel, cand):
            return False
    elif kind == "dir":
        if not (coarse_dir and _under_dir(rel, cand)):
            return False
    else:  # descriptive loci are never auto-matched
        return False
    lr = locus["lines"]
    if lr is None:
        return True  # file-level match is enough when no line range is labeled
    if hit.start is None:
        return True  # detector gave no line; file match stands
    lo, hi = lr
    hs = hit.start
    he = hit.end if hit.end is not None else hit.start
    return (hs <= hi + tol) and (he >= lo - tol)


# ----------------------------------------------------------------------------
# Planning (pure; no side effects) -- used by both dry run and clone run
# ----------------------------------------------------------------------------
def plan_entry(source, entry, args):
    """Build a structured, side-effect-free plan for one non-embargoed entry."""
    eid = entry.get("id", "<no-id>")
    target = entry.get("target", {}) or {}
    url = target.get("url")
    comp = safe_component(eid)
    workdir = args.workdir or "<workdir>"
    aff_dir = os.path.join(workdir, comp, "affected")
    fix_dir = os.path.join(workdir, comp, "fixed")

    aff_ref, aff_reason = resolve_affected_ref(entry)
    fix_ref, fix_reason = resolve_fixed_ref(entry)

    cases = []
    for case in entry.get("cases", []) or []:
        if not isinstance(case, dict):
            continue
        side, how = classify_case_side(case, aff_ref, fix_ref)
        loci = case_loci(case)
        kinds = [l["kind"] for l in loci]
        if "file" in kinds:
            mappable = "file"
        elif "dir" in kinds and args.coarse_dir_match:
            mappable = "dir(coarse)"
        elif "dir" in kinds:
            mappable = "needs-concrete-locus (dir hint only; enable --coarse-dir-match or add a file path)"
        else:
            mappable = "needs-concrete-locus (descriptive locus; add file path + line range)"
        side_ref = aff_ref if side == "affected" else fix_ref
        cases.append(
            {
                "case_id": case.get("case_id"),
                "kind": case.get("kind"),
                "side": side,
                "side_decision": how,
                "checkout_resolvable": side_ref is not None,
                "loci": [
                    {"raw": l["raw"], "candidate": l["candidate"], "locus_kind": l["kind"], "lines": l["lines"]}
                    for l in loci
                ],
                "mappable": mappable,
            }
        )

    def ref_plan(ref, reason, dest):
        if ref is None:
            return {"resolvable": False, "reason": reason, "dest": dest}
        cands = tag_candidates(ref)
        if ref.kind == "tag":
            git_cmds = [["git", "clone", "--depth", "1", "--branch", c, str(url), dest] for c in cands]
        else:
            git_cmds = [["git", "clone", str(url), dest], ["git", "-C", dest, "checkout", "--detach", ref.value]]
        return {
            "resolvable": True,
            "ref": ref.value,
            "ref_kind": ref.kind,
            "ref_source": ref.source,
            "candidates": cands,
            "dest": dest,
            "git_commands_illustrative": git_cmds,
        }

    plan = {
        "entry_id": eid,
        "source": source,
        "target_url": url,
        "target_name": target.get("name"),
        "affected": ref_plan(aff_ref, aff_reason, aff_dir),
        "fixed": ref_plan(fix_ref, fix_reason, fix_dir),
        "cases": cases,
    }
    if args.detector_cmd:
        plan["detector_argv_affected"], _ = build_detector_argv(args.detector_cmd, aff_dir, None)
        if fix_ref is not None:
            plan["detector_argv_fixed"], _ = build_detector_argv(args.detector_cmd, fix_dir, None)
    else:
        plan["detector_cmd"] = "<detector-cmd not provided; pass --detector-cmd to see the exact invocation>"
    return plan


def format_plan(plans, skipped, args):
    lines = []
    lines.append("VERA real-target harness - DRY RUN (no --allow-clone)")
    lines.append("=" * 54)
    lines.append("labeled set : %s" % args.labeled)
    lines.append("workdir     : %s" % (args.workdir or "<none given; pass --workdir to clone>"))
    lines.append("detector    : %s" % (args.detector_cmd or "<none given; pass --detector-cmd>"))
    lines.append("coarse-dir  : %s" % ("on" if args.coarse_dir_match else "off"))
    lines.append("")
    lines.append("Would process %d non-embargoed entr(ies); skipping %d embargoed."
                 % (len(plans), len(skipped)))
    if skipped:
        lines.append("")
        lines.append("SKIPPED (embargoed / unfixed -- never cloned, never scored):")
        for s in skipped:
            lines.append("  - %s  [%s]  reason: %s" % (s["entry_id"], s["source"], s["reason"]))
    for p in plans:
        lines.append("")
        lines.append("-" * 54)
        lines.append("ENTRY %s  (%s)" % (p["entry_id"], p["target_name"]))
        lines.append("  target url: %s" % p["target_url"])
        for side in ("affected", "fixed"):
            rp = p[side]
            if rp["resolvable"]:
                lines.append("  %-8s -> %s @ %s (%s, via %s)"
                             % (side, rp["dest"], rp["ref"], rp["ref_kind"], rp["ref_source"]))
                for cmd in rp["git_commands_illustrative"]:
                    lines.append("              $ " + " ".join(shlex.quote(x) for x in cmd))
            else:
                lines.append("  %-8s -> NOT RESOLVABLE: %s" % (side, rp["reason"]))
        key = "detector_argv_affected"
        if key in p:
            lines.append("  detector (affected): $ " + " ".join(shlex.quote(x) for x in p[key]))
        if "detector_argv_fixed" in p:
            lines.append("  detector (fixed)   : $ " + " ".join(shlex.quote(x) for x in p["detector_argv_fixed"]))
        lines.append("  cases:")
        for c in p["cases"]:
            lines.append("    %-48s %-8s side=%-8s %s"
                         % (c["case_id"], c["kind"], c["side"], c["mappable"]))
    n_needs = sum(1 for p in plans for c in p["cases"] if str(c["mappable"]).startswith("needs"))
    lines.append("")
    lines.append("NOTE: %d case(s) are not auto-mappable yet because their locus is a"
                 " directory hint or descriptive text." % n_needs)
    lines.append("      Those cases will NOT be flagged (counted honestly, never guessed).")
    lines.append("      Give them a concrete file path + line range to make them scorable.")
    lines.append("")
    lines.append("This was a DRY RUN. Nothing was cloned, fetched, or executed.")
    lines.append("Re-run with --allow-clone --workdir DIR --detector-cmd '...' to execute.")
    return "\n".join(lines)


# ----------------------------------------------------------------------------
# Git + detector execution (ONLY reached under --allow-clone)
# ----------------------------------------------------------------------------
def _git_env():
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"   # never block on interactive auth
    env["GIT_LFS_SKIP_SMUDGE"] = "1"   # do not fetch arbitrary LFS payloads
    env.setdefault("GIT_ASKPASS", "")
    return env


def _run(argv, timeout, cwd=None):
    """Run a subprocess, return (returncode, stdout, stderr). No shell."""
    try:
        proc = subprocess.run(
            argv,
            cwd=cwd,
            env=_git_env() if argv and argv[0] == "git" else None,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after %ss" % timeout
    except FileNotFoundError as exc:
        return 127, "", str(exc)


def clone_checkout(url, dest, ref, git_bin, timeout, fresh):
    """Clone url into dest and check out ref. Returns (ok, used_ref, detail).
    Hooks are disabled via -c core.hooksPath=. Never runs target code."""
    if os.path.isdir(dest) and os.listdir(dest):
        if fresh:
            shutil.rmtree(dest)
        else:
            return (True, "(reused existing checkout)", "dest already populated; pass --fresh to re-clone")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    base = [git_bin, "-c", "core.hooksPath=", "-c", "advice.detachedHead=false"]
    if ref.kind == "tag":
        last = ""
        for cand in tag_candidates(ref):
            if os.path.isdir(dest):
                shutil.rmtree(dest, ignore_errors=True)
            rc, _o, err = _run(base + ["clone", "--depth", "1", "--branch", cand, url, dest], timeout)
            if rc == 0:
                return (True, cand, "shallow clone at tag %s" % cand)
            last = err.strip().splitlines()[-1] if err.strip() else ("rc=%d" % rc)
        return (False, "", "tag clone failed (tried %s): %s" % (", ".join(tag_candidates(ref)), last))
    # sha: full clone, then detached checkout
    rc, _o, err = _run(base + ["clone", url, dest], timeout)
    if rc != 0:
        return (False, "", "clone failed: %s" % (err.strip().splitlines()[-1] if err.strip() else "rc=%d" % rc))
    rc, _o, err = _run(base + ["-C", dest, "checkout", "--detach", ref.value], timeout)
    if rc != 0:
        # try fetching the exact object (some servers allow SHA-in-want)
        _run(base + ["-C", dest, "fetch", "--depth", "1", "origin", ref.value], timeout)
        rc, _o, err = _run(base + ["-C", dest, "checkout", "--detach", ref.value], timeout)
    if rc != 0:
        return (False, "", "checkout %s failed: %s"
                % (ref.value, err.strip().splitlines()[-1] if err.strip() else "rc=%d" % rc))
    return (True, ref.value, "full clone + detached checkout at %s" % ref.value)


def run_detector(template, checkout_dir, timeout, scratch_dir):
    """Run the caller's detector against a checkout. Returns (hits, meta)."""
    output_file = None
    if "{output}" in template:
        output_file = os.path.join(scratch_dir, "detector-output.json")
    argv, uses_output = build_detector_argv(template, checkout_dir, output_file)
    rc, out, err = _run(argv, timeout, cwd=checkout_dir)
    text = out
    if uses_output and output_file and os.path.isfile(output_file):
        try:
            with open(output_file, "r", encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            text = out
    hits = parse_detector_output(text)
    meta = {
        "argv": argv,
        "returncode": rc,
        "n_hits": len(hits),
        "stderr_tail": (err.strip().splitlines()[-3:] if err.strip() else []),
    }
    # Semgrep uses rc=1 to mean "findings present", which is not an error.
    return hits, meta


def execute_entry(source, entry, args, git_bin):
    """Clone, run the detector, and map results for one entry. Returns
    (flagged_case_ids, entry_report)."""
    eid = entry.get("id", "<no-id>")
    target = entry.get("target", {}) or {}
    url = target.get("url")
    comp = safe_component(eid)
    entry_root = os.path.abspath(os.path.join(args.workdir, comp))
    if not within(args.workdir, entry_root):
        return [], {"entry_id": eid, "error": "refusing path outside workdir: %s" % entry_root}
    dests = {"affected": os.path.join(entry_root, "affected"),
             "fixed": os.path.join(entry_root, "fixed")}

    aff_ref, aff_reason = resolve_affected_ref(entry)
    fix_ref, fix_reason = resolve_fixed_ref(entry)
    refs = {"affected": (aff_ref, aff_reason), "fixed": (fix_ref, fix_reason)}

    report = {"entry_id": eid, "source": source, "target_url": url,
              "checkouts": {}, "cases": []}
    checkouts = {}  # side -> {"dir":..., "hits":[Hit], "ok":bool}

    if not url:
        report["error"] = "entry.target.url missing; cannot clone"
        return [], report

    for side in ("affected", "fixed"):
        ref, reason = refs[side]
        if ref is None:
            report["checkouts"][side] = {"resolvable": False, "reason": reason}
            continue
        ok, used, detail = clone_checkout(url, dests[side], ref, git_bin, args.timeout, args.fresh)
        side_rep = {"resolvable": True, "ref": ref.value, "ref_source": ref.source,
                    "dir": dests[side], "clone_ok": ok, "detail": detail}
        if ok:
            hits, dmeta = run_detector(args.detector_cmd, dests[side], args.timeout, entry_root)
            side_rep["detector"] = dmeta
            checkouts[side] = {"dir": dests[side], "hits": hits, "ok": True}
        report["checkouts"][side] = side_rep

    flagged = []
    for case in entry.get("cases", []) or []:
        if not isinstance(case, dict):
            continue
        cid = case.get("case_id")
        side, how = classify_case_side(case, aff_ref, fix_ref)
        loci = case_loci(case)
        crep = {"case_id": cid, "kind": case.get("kind"), "side": side,
                "side_decision": how, "flagged": False, "reason": "", "matches": []}
        co = checkouts.get(side)
        if co is None or not co.get("ok"):
            crep["reason"] = "checkout for '%s' side unavailable (unresolved or clone failed)" % side
            report["cases"].append(crep)
            continue
        usable = [l for l in loci if l["kind"] == "file" or (l["kind"] == "dir" and args.coarse_dir_match)]
        if not usable:
            crep["reason"] = "no concrete locus (descriptive/dir-only); not auto-mapped (author-verify)"
            report["cases"].append(crep)
            continue
        for hit in co["hits"]:
            for l in usable:
                if hit_matches_locus(hit, co["dir"], l, args.line_tolerance, args.coarse_dir_match):
                    crep["matches"].append(
                        {"locus": l["candidate"], "hit_path": normalize_hit_path(hit.path, co["dir"]),
                         "hit_line": hit.start}
                    )
        if crep["matches"]:
            crep["flagged"] = True
            crep["reason"] = "detector hit matched a concrete locus"
            flagged.append(cid)
        else:
            crep["reason"] = "no detector hit matched this locus"
        report["cases"].append(crep)
    return flagged, report


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(
        prog="run_targets.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Reproduce a VERA detector submission against the REAL third-party\n"
            "source the public corpus points at. Clones are OPT-IN (--allow-clone);\n"
            "without it this prints a dry-run plan and does nothing. Embargoed /\n"
            "unfixed entries are always skipped. The harness clones source and runs\n"
            "a static detector; it never builds, runs, or exploits the target code."
        ),
        epilog=(
            "Examples:\n"
            "  # 1) See exactly what WOULD happen (no network, no disk writes):\n"
            "  python3 harness/run_targets.py --labeled data/seed\n\n"
            "  # 2) Actually clone + scan with semgrep (you opt in):\n"
            "  python3 harness/run_targets.py --labeled data/seed \\\n"
            "      --allow-clone --workdir /tmp/vera-targets \\\n"
            "      --detector-cmd 'semgrep --quiet --json --config detection-rules/semgrep {checkout}' \\\n"
            "      --out /tmp/vera-targets/findings.json\n\n"
            "  # 3) Score the produced findings with the existing scorer:\n"
            "  python3 harness/score.py --labeled data/seed --findings /tmp/vera-targets/findings.json\n"
        ),
    )
    p.add_argument("--labeled", metavar="PATH", required=True,
                   help="labeled set: a directory of *.json entries, or one JSON file")
    p.add_argument("--allow-clone", action="store_true",
                   help="OPT IN to cloning third-party repos and running the detector. "
                        "Without this flag the harness only prints a dry-run plan.")
    p.add_argument("--workdir", metavar="DIR",
                   help="isolated directory to clone into (required with --allow-clone). "
                        "One subdirectory per entry; the harness never writes outside it.")
    p.add_argument("--detector-cmd", metavar="CMD",
                   help="detector command template; use {checkout} for the checkout path "
                        "(appended if omitted) and optional {output} for a JSON output file. "
                        "Must emit Semgrep JSON, SARIF, or a simple findings JSON.")
    p.add_argument("--out", metavar="PATH",
                   help="where to write the VERA findings.json (default: <workdir>/findings.json "
                        "in clone mode; in dry run, writes a plan JSON here if given)")
    p.add_argument("--report", metavar="PATH",
                   help="where to write the detailed run/plan report JSON "
                        "(default: alongside --out as *.report.json)")
    p.add_argument("--detector-name", default="vera-real-target", metavar="NAME",
                   help="detector name recorded in findings.json (default: vera-real-target)")
    p.add_argument("--detector-version", default="0", metavar="VER",
                   help="detector version recorded in findings.json")
    p.add_argument("--coarse-dir-match", action="store_true",
                   help="also map detector hits by DIRECTORY when a case locus is only a "
                        "directory hint (off by default to avoid over-crediting)")
    p.add_argument("--line-tolerance", type=int, default=DEFAULT_LINE_TOL, metavar="N",
                   help="line-overlap slack when a case locus gives a line range (default %d)"
                        % DEFAULT_LINE_TOL)
    p.add_argument("--timeout", type=int, default=600, metavar="SECS",
                   help="per-subprocess timeout for git and the detector (default 600)")
    p.add_argument("--git-bin", default="git", metavar="PATH", help="git executable (default: git)")
    p.add_argument("--fresh", action="store_true",
                   help="wipe and re-clone per-entry checkouts that already exist in --workdir")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)

    try:
        entry_pairs = load_entries(args.labeled)
    except ValueError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 1

    runnable = []
    skipped = []
    for source, entry in entry_pairs:
        if _entry_is_embargoed(entry):
            prov = entry.get("provenance", {}) if isinstance(entry.get("provenance"), dict) else {}
            skipped.append({
                "entry_id": entry.get("id", "<no-id>"),
                "source": source,
                "reason": "embargoed/unfixed (disclosure_status=%r, embargo.public_release=%r)"
                          % (prov.get("disclosure_status"),
                             (prov.get("embargo") or {}).get("public_release")
                             if isinstance(prov.get("embargo"), dict) else None),
            })
        else:
            runnable.append((source, entry))

    # -------- DRY RUN (default): plan only, no network, no execution --------
    if not args.allow_clone:
        plans = [plan_entry(source, entry, args) for source, entry in runnable]
        print(format_plan(plans, skipped, args))
        plan_doc = {
            "generated": now_iso(),
            "mode": "dry-run",
            "labeled": args.labeled,
            "note": ("Dry run. No repository was cloned, fetched, or executed. "
                     "Re-run with --allow-clone to execute."),
            "generated_by": "VERA real-target harness (Satyajeeth Suresh Kannan, AI-assisted / Claude)",
            "skipped_embargoed": skipped,
            "plans": plans,
        }
        out_path = args.out or args.report
        if out_path:
            with open(out_path, "w", encoding="utf-8") as fh:
                json.dump(plan_doc, fh, indent=2)
                fh.write("\n")
            print("\nwrote plan JSON -> %s" % out_path)
        return 0

    # -------- CLONE RUN (opt-in): clone, detect, map, write findings --------
    if not args.workdir:
        sys.stderr.write("error: --allow-clone requires --workdir DIR\n")
        return 1
    if not args.detector_cmd:
        sys.stderr.write("error: --allow-clone requires --detector-cmd 'CMD'\n")
        return 1
    if shutil.which(args.git_bin) is None:
        sys.stderr.write("error: git executable %r not found on PATH\n" % args.git_bin)
        return 1

    os.makedirs(args.workdir, exist_ok=True)
    out_path = args.out or os.path.join(args.workdir, "findings.json")
    report_path = args.report or (os.path.splitext(out_path)[0] + ".report.json")

    all_flagged = []
    entry_reports = []
    for source, entry in runnable:
        flagged, rep = execute_entry(source, entry, args, args.git_bin)
        all_flagged.extend(flagged)
        entry_reports.append(rep)

    findings = {
        "detector": {
            "name": args.detector_name,
            "version": args.detector_version,
            "kind": "real-target",
            "note": ("Produced by the VERA real-target harness: cloned each "
                     "non-embargoed target and mapped detector hits to labeled "
                     "cases by file/locus. Detector command: %s" % args.detector_cmd),
            "detector_cmd": args.detector_cmd,
            "generated": now_iso(),
            "generated_by": "VERA real-target harness (Satyajeeth Suresh Kannan, AI-assisted / Claude)",
        },
        "flagged": sorted(set(all_flagged)),
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(findings, fh, indent=2)
        fh.write("\n")

    report_doc = {
        "generated": now_iso(),
        "mode": "clone-run",
        "labeled": args.labeled,
        "workdir": os.path.abspath(args.workdir),
        "detector_cmd": args.detector_cmd,
        "generated_by": "VERA real-target harness (Satyajeeth Suresh Kannan, AI-assisted / Claude)",
        "skipped_embargoed": skipped,
        "n_entries_processed": len(entry_reports),
        "n_flagged": len(findings["flagged"]),
        "entries": entry_reports,
    }
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report_doc, fh, indent=2)
        fh.write("\n")

    print("VERA real-target harness: processed %d entr(ies), skipped %d embargoed."
          % (len(entry_reports), len(skipped)))
    print("flagged %d case(s)" % len(findings["flagged"]))
    print("findings -> %s" % out_path)
    print("report   -> %s" % report_path)
    print("score it : python3 %s --labeled %s --findings %s"
          % (os.path.join(os.path.dirname(HERE), "harness", "score.py"), args.labeled, out_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
