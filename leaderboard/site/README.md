# VERA leaderboard site

A single self-contained static page that renders the VERA leaderboard, flaw
classes, and the real-world CVE corpus. No build step at serve time, no runtime
network calls - all data is inlined into `index.html`.

## Files

- `index.template.html` - the page (HTML + inlined CSS + inlined JS). Contains
  the placeholder `__VERA_DATA__`.
- `build_site.py` (in `../`) - runs the local scorer on both reference baselines,
  reads the corpus, and writes:
  - `data.json` - machine-readable snapshot of everything the page shows.
  - `index.html` - the template with `__VERA_DATA__` replaced by that snapshot.
- `index.html` / `data.json` - generated; safe to commit so the site serves
  without a build.

## Regenerate

```
python3 leaderboard/build_site.py
```

Run it after any change to the corpus (`data/seed/`), the baselines
(`baseline/out/*.json`), or the class metadata. It is stdlib-only and makes no
network calls.

## What the numbers are

- The **leaderboard** and **flaw-class** tables are scored on the *fixture set*
  (`baseline/labeled/`, derived from the rule-pack tests) - the corpus the
  reference baselines can run on directly.
- The **corpus** table is the real-world provenance: the public (non-embargoed)
  entries in `data/seed/`. Embargoed author findings are counted in the totals
  but never listed with loci.

The page labels this distinction in its own copy so a reader is not misled.

## Deploy to GitHub Pages (Jeetu)

This is the real, durable home for the leaderboard - his to publish.

1. Commit `leaderboard/site/` (including the generated `index.html` and
   `data.json`) to the VERA repo.
2. In the repo settings, enable GitHub Pages from the branch, folder
   `/leaderboard/site` (or copy the folder to `/docs` and point Pages there).
3. The page is self-contained, so it works as-is once served over HTTP.

Before any public deploy:
- Confirm the final benchmark name (replace the "VERA working name" banner).
- Author-verify the corpus loci.
- The site already shows only non-embargoed entries; keep it that way until a
  vendor fix + advisory (or explicit go-ahead) lands for each embargoed finding.
