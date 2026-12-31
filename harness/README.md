# VERA harness

**WORKING NAME - Jeetu to approve or rename.**

Two stdlib-only, no-network Python tools (tested on 3.9):

- `score.py` - the **scorer**. Scores a detector submission against a VERA labeled
  set and reports find-rate AND false-positive-rate, overall and per flaw-class.
  Has `--selftest` and `--validate`. See `../README.md` and `../leaderboard/README.md`,
  or run `python3 score.py --help`.
- `run_targets.py` - the **real-target harness** (this document). Makes the public
  real-CVE corpus *runnable*: for anyone who opts in, it clones each public target,
  runs a detector they supply, maps the results back to the labeled cases, and
  writes a `findings.json` that `score.py` consumes directly.

Author: Satyajeeth Suresh Kannan. Assembled with AI assistance (Claude). No emojis
by project rule.

---

## `run_targets.py` - what it does and the safety model

`score.py` scores a detector once someone has already produced a `findings.json`.
`run_targets.py` closes that loop against the **real third-party source** the public
entries point at, so a submission can be reproduced end to end instead of
hand-built.

For each **non-embargoed** entry it:

1. clones `entry.target.url` into an isolated, caller-provided `--workdir`;
2. checks out the **affected** (vulnerable) revision and, when known, the **fixed**
   revision, into separate per-entry subdirectories;
3. runs the caller's `--detector-cmd` against each checkout;
4. maps the detector's reported findings back to the entry's labeled cases by file
   path and (when given) line range;
5. writes a VERA `findings.json` plus a detailed, auditable run report.

### Safety properties (built in, not optional)

- **Opt-in.** With no `--allow-clone`, it does a **dry run**: it resolves and prints
  the exact plan (what it would clone, at which ref, and the literal `git` and
  detector commands) and touches no network. Cloning happens only behind
  `--allow-clone`.
- **Clone, never execute.** It runs `git clone`/`checkout` and the caller's
  **detector** command. It never builds, installs, imports, or runs the cloned
  code. `git` runs with hooks disabled (`-c core.hooksPath=`), LFS smudge skipped
  (`GIT_LFS_SKIP_SMUDGE=1`), and terminal auth off (`GIT_TERMINAL_PROMPT=0`), so a
  checkout cannot run repo-side code or hang on credentials.
- **Isolated.** Clones live only under `--workdir`, one subdirectory per entry; the
  harness refuses any path that escapes it.
- **Embargo-safe.** Entries marked embargoed / unfixed / reported-private (the same
  rule `score.py` uses, which covers the author findings `author-finding-a-*` and
  `author-finding-b-*`) are **skipped entirely** - never resolved, never cloned, never
  scored. There is deliberately no flag to include them.
- **No exploits.** It clones source and runs a static detector. It ships and
  generates no exploit or proof-of-concept.

The only network action is the external `git clone`, which is gated behind
`--allow-clone`. The Python itself imports stdlib only and makes no network calls.

---

## CLI

```
python3 run_targets.py --labeled PATH
                       [--allow-clone] [--workdir DIR] [--detector-cmd CMD]
                       [--out PATH] [--report PATH]
                       [--detector-name NAME] [--detector-version VER]
                       [--coarse-dir-match] [--line-tolerance N]
                       [--timeout SECS] [--git-bin PATH] [--fresh]
```

| flag | meaning |
|---|---|
| `--labeled PATH` | **required.** Labeled set: a directory of `*.json` entries, or one JSON file. |
| `--allow-clone` | Opt in to cloning and running the detector. Without it, dry run only. |
| `--workdir DIR` | Isolated clone directory (**required with `--allow-clone`**). One subdir per entry; never written outside. |
| `--detector-cmd CMD` | Detector command template (**required with `--allow-clone`**). See contract below. |
| `--out PATH` | Where to write the VERA `findings.json`. Default `<workdir>/findings.json` in clone mode. In dry run, writes a plan JSON here if given. |
| `--report PATH` | Where to write the detailed run/plan report JSON. Default: alongside `--out` as `*.report.json`. |
| `--detector-name NAME` | Name recorded in `findings.json` (default `vera-real-target`). |
| `--detector-version VER` | Version recorded in `findings.json`. |
| `--coarse-dir-match` | Also map hits by directory when a case locus is only a directory hint (off by default, to avoid over-crediting). |
| `--line-tolerance N` | Line-overlap slack when a case locus gives a line range (default 5). |
| `--timeout SECS` | Per-subprocess timeout for `git` and the detector (default 600). |
| `--git-bin PATH` | `git` executable (default `git`). |
| `--fresh` | Wipe and re-clone per-entry checkouts that already exist in `--workdir`. |

Exit status: `0` on success, `1` on a usage/data error.

---

## Detector-command contract

`--detector-cmd` is a template, split with shell-like quoting:

- `{checkout}` is replaced with the path to the checked-out repo. If you omit it,
  the checkout path is appended as the final argument (handy for Semgrep).
- `{output}` (optional) is replaced with a path the harness provides; if present,
  the harness reads the detector's JSON from that file instead of stdout.

The detector's output must be JSON in one of these shapes (tried in order):

- **Semgrep JSON** - `{"results": [{"path": ..., "start": {"line": N}, "end": {"line": M}}, ...]}`
- **SARIF** - `runs[].results[].locations[].physicalLocation.{artifactLocation.uri, region.startLine}`
- **VERA-simple** - `{"findings": [{"path": ..., "line": N}]}` or a bare array of such
  objects (`line` / `start_line` / `start.line` and `end` / `end_line` are accepted)
- **JSON Lines** - one such object per line

Anything else parses to zero hits (reported, never guessed).

---

## Usage

```
# 1) Dry run - see exactly what WOULD happen. No network, no disk writes.
python3 harness/run_targets.py --labeled data/seed

# 2) Opt in and scan with Semgrep (writes findings.json + report):
python3 harness/run_targets.py --labeled data/seed \
    --allow-clone --workdir /tmp/vera-targets \
    --detector-cmd 'semgrep --quiet --json --config detection-rules/semgrep {checkout}' \
    --out /tmp/vera-targets/findings.json

# 3) Score the produced findings with the existing scorer:
python3 harness/score.py --labeled data/seed --findings /tmp/vera-targets/findings.json
```

The dry run is the recommended first step every time: it shows the exact clone refs
and commands and flags any case that is not yet scorable, before anything touches the
network.

---

## How cases map to checkouts, and the honesty rule

Each case's `locus.ref` is matched to the resolved affected/fixed ref; if it matches
neither, the harness falls back by kind (`positive` -> affected revision,
`negative` -> fixed revision). A `negative` whose ref is the vulnerable revision (a
correctly-guarded sibling path) therefore maps to the affected checkout, as intended.

**Ref resolution.** Affected side: `affected.commit`, else a tag parsed from
`affected.ref_url` (`.../releases/tag/X` or `.../tree/X`), else a trailing `@ <sha>`
in `affected.versions`, else a bare version. Fixed side: `fixed.commit`, else
`fixed.version` (as a tag, trying both `X` and `vX`). If no checkout-able ref
resolves, that side is reported `NOT RESOLVABLE` and its cases are left unscored -
never guessed.

**Locus concreteness.** A case is only auto-flagged when it has a **concrete** locus
(a real file path, from `locus.files[].path`). The public corpus today carries some
**approximate / descriptive** loci (e.g. `"internal/server (HTTP/CORS setup)"`),
flagged for author verification before publication. Such cases are reported as
`needs-concrete-locus` and are **not** flagged - the harness never fabricates a match
it cannot localize. A directory hint can be matched coarsely with
`--coarse-dir-match`, but that is opt-in.

Consequence: to make a public entry *fully* runnable against its real target, give it
(1) a checkout-able `affected.commit` (the last vulnerable commit, usually the fix
PR's base) and (2) concrete `locus.files[].path` + `lines` for each case. Until then
the dry-run plan tells you exactly which cases still need this.

---

## Outputs

- `findings.json` - a standard VERA detector submission
  (`{"detector": {...}, "flagged": ["ENTRY-ID::case", ...]}`), directly scorable by
  `score.py`. The `detector` block records the detector name/version, the exact
  detector command, a timestamp, and a `generated_by` credit line.
- `*.report.json` - a per-entry audit trail: resolved refs, clone results, detector
  return code and hit counts, and the mapping decision + matched hits for every case.
  In dry run this is the plan document instead.

---

## Integrity and provenance

- Embargoed author findings are never cloned or scored (see above).
- Third-party targets are public, fixed CVEs; the harness only clones public source
  and runs a static detector over it. It records facts and references and ships no
  advisory prose and no exploit.
- All factual fields in an entry (refs, commits, CWE ids, loci) are the author's to
  re-verify before any publication, upload, or submission.
