#!/usr/bin/env python3
# VERA stronger reference baseline (stdlib-only, no network, no emojis).
#
# This is a SECOND reference submission for the VERA benchmark. Where detect.py
# is a deliberately shallow line/window regex matcher built to be beaten, this
# detector is a genuinely stronger floor:
#
#   * For PYTHON loci it parses the file with the standard-library `ast` module
#     and classifies the construct structurally (not by substring). That removes
#     the two regex failure modes on the Python fixtures:
#       - class 2 (permissive CORS): it only flags an add_middleware/CORSMiddleware
#         call that has BOTH allow_origins == "*" (wildcard) AND allow_credentials
#         == True. The regex baseline over-flags the "wildcard but credentials
#         False" safe case and cannot read keyword order; the AST detector gets
#         the credentials nuance right.
#       - class 3 (inert control): it flags an auth-named function whose body does
#         no validation (a single constant return, or a pure no-op), and an
#         auth/api-key middleware installed with a None credential. The regex
#         baseline catches only the single blatant constant-return and misses the
#         no-op guard and the empty-credential middleware, while mis-firing on the
#         "real" guard that merely contains the word "return True".
#       - class 1 (loopback/DNS-rebinding): it flags enable_dns_rebinding_protection
#         == False and a TransportSecurityMiddleware built with no settings / None.
#
#   * For NON-PYTHON loci (Go, TypeScript, ...) there is no stdlib parser, so it
#     FALLS BACK to the exact regex heuristics from detect.py (imported, not
#     copied, so the two baselines stay in lock-step on those languages).
#
# It reads loci.json (candidate loci + case ids, WITHOUT the ground-truth kind)
# and the fixture code, then writes a VERA detector submission to
# out/findings_ast.json in the SAME shape as detect.py's out/findings.json:
#   { "detector": {...}, "flagged": ["ENTRY-ID::case", ...] }
#
# Design constraints (hard): Python 3 standard library ONLY; no network; no
# emojis (project rule). Author: Satyajeeth Suresh Kannan; AI-assisted (Claude).
import ast
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import detect  # reuse detect.PATTERNS + detect.window_text for non-Python loci

LOCI = os.path.join(HERE, "loci.json")
OUT = os.path.join(HERE, "out", "findings_ast.json")

# An auth-ish identifier. Gates the inert-guard rule so returning a constant from
# a non-security helper (compute_total) is NOT flagged.
import re
AUTH_NAME = re.compile(
    r"(auth|verif|login|require|permission|guard|admin|token|credential|access|session)",
    re.IGNORECASE,
)


# ----------------------------------------------------------------------------
# Small AST predicates
# ----------------------------------------------------------------------------
def _const_is(node, value):
    """True when node is a literal that IS `value` (identity, for True/False/None)."""
    return isinstance(node, ast.Constant) and node.value is value


def _func_name(call):
    f = call.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return ""


def _has_positional_name(call, wanted):
    """True when a positional argument is a bare Name/Attribute equal to `wanted`."""
    for a in call.args:
        if isinstance(a, ast.Name) and a.id == wanted:
            return True
        if isinstance(a, ast.Attribute) and a.attr == wanted:
            return True
    return False


def _is_wildcard_origin(node):
    """True when an allow_origins value is, or contains, the wildcard "*"."""
    if isinstance(node, ast.Constant) and node.value == "*":
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for el in node.elts:
            if isinstance(el, ast.Constant) and el.value == "*":
                return True
    return False


def _keywords(call):
    return {k.arg: k.value for k in call.keywords if k.arg}


# ----------------------------------------------------------------------------
# Class predicates (Python)
# ----------------------------------------------------------------------------
def is_permissive_cors(call):
    """Class 2: a CORS middleware add with wildcard origin AND credentials on."""
    name = _func_name(call)
    is_cors_add = (
        (name == "add_middleware" and _has_positional_name(call, "CORSMiddleware"))
        or "corsmiddleware" in name.lower()
    )
    if not is_cors_add:
        return False
    kw = _keywords(call)
    origins = kw.get("allow_origins")
    creds = kw.get("allow_credentials")
    return (
        origins is not None
        and creds is not None
        and _is_wildcard_origin(origins)
        and _const_is(creds, True)
    )


def is_rebinding_disabled(call):
    """Class 1: DNS-rebinding protection explicitly off, or middleware built bare."""
    for k in call.keywords:
        if k.arg == "enable_dns_rebinding_protection" and _const_is(k.value, False):
            return True
    if _func_name(call) == "TransportSecurityMiddleware":
        if call.args and _const_is(call.args[0], None):
            return True
        if not call.args and not call.keywords:
            return True
    return False


def is_empty_credential_middleware(call):
    """Class 3: an auth/api-key middleware installed with a None credential."""
    name = _func_name(call).lower()
    if "middleware" not in name:
        return False
    if not any(tok in name for tok in ("auth", "api_key", "apikey", "credential")):
        return False
    for sub in ast.walk(call):
        if sub is call:
            continue
        if isinstance(sub, ast.Constant) and sub.value is None:
            return True
    return False


def is_inert_guard(fn):
    """Class 3: an auth-named function whose body performs no validation.

    Flags a single constant return (e.g. `return True`) and a pure no-op
    (`pass`, bare return, docstring/ellipsis only). Any real statement -- an
    assignment, an `if`, a raise, a call -- means the guard actually does
    something, so it is NOT flagged (this is how the safe `..._real` fixtures and
    the non-auth `compute_total` fixture stay negative).
    """
    if not AUTH_NAME.search(fn.name):
        return False
    body = list(fn.body)
    # Drop a leading docstring.
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    if not body:
        return True  # docstring-only / empty body -> never validates
    for st in body:
        if isinstance(st, ast.Pass):
            continue
        if isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant):
            continue  # bare constant / Ellipsis
        if isinstance(st, ast.Return):
            if st.value is None or isinstance(st.value, ast.Constant):
                continue  # bare return, or return of a literal
            return False  # returns an expression -> does real work
        return False  # any other statement -> real logic
    return True


def _def_anchor(node):
    """The locus line make_labeled.py records for a def (decorator-aware)."""
    anchor = node.lineno
    for d in getattr(node, "decorator_list", []):
        anchor = min(anchor, d.lineno)
    return anchor


def python_vuln_lines(path):
    """Return the set of locus line numbers the AST judges vulnerable.

    Returns None when the file does not parse, so the caller can fall back to the
    regex heuristics for that file instead of silently flagging nothing.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
    except (SyntaxError, ValueError):
        return None
    lines = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if is_inert_guard(node):
                lines.add(_def_anchor(node))
        elif isinstance(node, ast.Call):
            if (
                is_permissive_cors(node)
                or is_rebinding_disabled(node)
                or is_empty_credential_middleware(node)
            ):
                lines.add(node.lineno)
    return lines


# ----------------------------------------------------------------------------
# Driver
# ----------------------------------------------------------------------------
def main():
    with open(LOCI, "r", encoding="utf-8") as fh:
        loci = json.load(fh)

    py_vuln = {}     # path -> set(vuln lines) or None (parse failure)
    file_lines = {}  # path -> source lines (for the regex fallback)
    flagged = []
    n_ast = n_regex = 0

    for rec in loci:
        fp = os.path.normpath(os.path.join(HERE, rec["file"]))
        line = rec["line"]
        ext = os.path.splitext(fp)[1].lower()

        decided_by_ast = False
        if ext == ".py":
            if fp not in py_vuln:
                py_vuln[fp] = python_vuln_lines(fp)
            vlines = py_vuln[fp]
            if vlines is not None:
                n_ast += 1
                if line in vlines:
                    flagged.append(rec["case_id"])
                decided_by_ast = True

        if not decided_by_ast:
            n_regex += 1
            if fp not in file_lines:
                with open(fp, "r", encoding="utf-8") as fh:
                    file_lines[fp] = fh.readlines()
            window = detect.window_text(file_lines[fp], line)
            if any(p.search(window) for p in detect.PATTERNS):
                flagged.append(rec["case_id"])

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    sub = {
        "detector": {
            "name": "vera-baseline-ast",
            "version": "0.2",
            "kind": "static-ast+regex",
            "note": (
                "Stronger stdlib baseline: Python loci classified with the ast "
                "module (CORS wildcard+credentials, inert/no-op auth guards, "
                "empty-credential middleware, DNS-rebinding-off); non-Python loci "
                "fall back to the detect.py regex heuristics. No network."
            ),
        },
        "flagged": sorted(set(flagged)),
    }
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(sub, fh, indent=2)
        fh.write("\n")
    print(
        "detect_ast: flagged %d of %d loci (ast=%d, regex-fallback=%d) -> %s"
        % (len(sub["flagged"]), len(loci), n_ast, n_regex, OUT)
    )


if __name__ == "__main__":
    main()
