#!/usr/bin/env python3
# VERA baseline detector (naive, stdlib-only, no network, no emojis).
#
# A DELIBERATELY SHALLOW baseline, built to be beaten. It does line/window-level
# pattern matching for the three VERA flaw classes. It catches the loud,
# syntactic cases (an origin check switched off, a wildcard CORS origin) and
# MISSES the comprehension-class cases (a guard present on one route but absent
# on its sibling; a default that renders a control inert), while over-flagging
# some safe code. Scoring it therefore demonstrates why find-rate ALONE is
# misleading and why a false-positive-rate belongs in the benchmark.
#
# It reads loci.json (candidate loci + case ids, WITHOUT the ground-truth kind)
# and the fixture code, then writes a VERA detector submission (flagged ids).
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
LOCI = os.path.join(HERE, "loci.json")
OUT = os.path.join(HERE, "out", "findings.json")
WINDOW_AHEAD = 4  # lines of context after the locus line (handles multi-line calls)

PATTERNS = [
    # class 1: loopback origin / DNS-rebinding / cross-site WebSocket hijack
    re.compile(r'enable_dns_rebinding_protection\s*=\s*False'),
    re.compile(r'enableDnsRebindingProtection\s*:\s*false'),
    re.compile(r'TransportSecurityMiddleware\(\s*None\s*\)'),
    re.compile(r'InsecureSkipVerify\s*:\s*true'),
    re.compile(r'CheckOrigin[\s\S]{0,80}return\s+true'),
    re.compile(r'new\s+SSEServerTransport'),
    re.compile(r'new\s+StreamableHTTPServerTransport\s*\('),   # naive: over-flags the guarded one
    # class 2: permissive CORS wildcard origin (ignores the credentials nuance -> over-flags)
    re.compile(r'(allow_origins|AllowedOrigins|origin)\s*[:=]\s*(\[\s*)?["\']\*["\']'),
    re.compile(r'origin\s*:\s*["\']\*["\']'),
    # class 3: only the blatant constant-return guard; misses sibling-route-absent
    re.compile(r'(?:def|func|function)\s+\w*(?:auth|verif|check|author)\w*[\s\S]{0,140}return\s+(?:true|True|nil|None)'),
]


def window_text(lines, line_1based):
    start = max(0, line_1based - 1)
    end = min(len(lines), start + 1 + WINDOW_AHEAD)
    return "".join(lines[start:end])


def main():
    with open(LOCI, "r", encoding="utf-8") as fh:
        loci = json.load(fh)
    cache = {}
    flagged = []
    for rec in loci:
        fp = os.path.normpath(os.path.join(HERE, rec["file"]))
        if fp not in cache:
            with open(fp, "r", encoding="utf-8") as fh:
                cache[fp] = fh.readlines()
        w = window_text(cache[fp], rec["line"])
        if any(p.search(w) for p in PATTERNS):
            flagged.append(rec["case_id"])
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    sub = {
        "detector": {
            "name": "vera-baseline-grep",
            "version": "0.1",
            "kind": "static-naive",
            "note": "Deliberately shallow stdlib pattern baseline. Catches syntactic origin/CORS cases; misses inert/sibling-route (comprehension-class) cases and over-flags some safe code. Meant to be beaten.",
        },
        "flagged": sorted(set(flagged)),
    }
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(sub, fh, indent=2)
        fh.write("\n")
    print("detect: flagged %d of %d loci -> %s" % (len(sub["flagged"]), len(loci), OUT))


if __name__ == "__main__":
    main()
