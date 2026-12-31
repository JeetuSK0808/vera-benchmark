#!/usr/bin/env python3
# VERA figure generator (WORKING NAME). Stdlib-only, no network.
#
# Writes site/fig-find-vs-fp.svg: the signature VERA plot - each detector placed
# by find-rate (y, higher is better) against false-positive-rate (x, lower is
# better). The ideal detector sits at the top-left corner (find all, flag no safe
# code). The reference baselines sit far from it: that headroom is the benchmark.
#
# Reads leaderboard/site/data.json (produced by build_site.py). Emits a
# standalone, self-describing SVG that also inlines cleanly into the page.
#
# Author: Satyajeeth Suresh Kannan. Built with AI assistance (Claude). No emojis.

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SITE = os.path.join(HERE, "site")
DATA = os.path.join(SITE, "data.json")

# Canvas / plot geometry
W, H = 760, 440
ML, MR, MT, MB = 70, 215, 34, 56      # margins (wide right margin for legend)
PX0, PY0 = ML, MT                       # plot top-left
PW, PH = W - ML - MR, H - MT - MB       # plot size
X_MAX = 0.5                              # false-positive-rate axis max
Y_MAX = 1.0                             # find-rate axis max

COL = {
    "bg": "#0b0f17", "panel": "#121826", "line": "#223049", "grid": "#1a2336",
    "ink": "#e7edf7", "mut": "#9fb0c9", "dim": "#6c7d99",
    "accent": "#58b6ff", "accent2": "#7cf0c6", "ideal": "#ffd27d",
}
POINT_COLORS = ["#7cf0c6", "#58b6ff", "#c58bff", "#ff9bb0", "#ffd27d"]


def sx(fp):
    return PX0 + (min(fp, X_MAX) / X_MAX) * PW


def sy(find):
    return PY0 + (1 - (min(find, Y_MAX) / Y_MAX)) * PH


def esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def build_svg(data):
    lb = data["leaderboard"]
    parts = []
    a = parts.append
    a('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" '
      'font-family="system-ui,-apple-system,Segoe UI,Roboto,sans-serif" '
      'role="img" aria-label="Find-rate versus false-positive-rate for VERA detectors">' % (W, H))
    a('<rect width="%d" height="%d" fill="%s"/>' % (W, H, COL["bg"]))
    a('<rect x="%d" y="%d" width="%d" height="%d" fill="%s" stroke="%s"/>'
      % (PX0, PY0, PW, PH, COL["panel"], COL["line"]))

    # Grid + axis ticks
    for i in range(0, 6):               # x gridlines every 0.1
        fp = i * 0.1
        x = sx(fp)
        a('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="%s" stroke-width="1"/>'
          % (x, PY0, x, PY0 + PH, COL["grid"]))
        a('<text x="%.1f" y="%d" fill="%s" font-size="11" text-anchor="middle">%d%%</text>'
          % (x, PY0 + PH + 18, COL["mut"], int(fp * 100)))
    for i in range(0, 6):               # y gridlines every 0.2
        find = i * 0.2
        y = sy(find)
        a('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" stroke-width="1"/>'
          % (PX0, y, PX0 + PW, y, COL["grid"]))
        a('<text x="%d" y="%.1f" fill="%s" font-size="11" text-anchor="end">%d%%</text>'
          % (PX0 - 10, y + 4, COL["mut"], int(find * 100)))

    # Axis titles
    a('<text x="%.1f" y="%d" fill="%s" font-size="12.5" text-anchor="middle">False-positive rate  (lower is better -&gt;)</text>'
      % (PX0 + PW / 2, H - 14, COL["mut"]))
    a('<text transform="translate(18,%.1f) rotate(-90)" fill="%s" font-size="12.5" text-anchor="middle">Find-rate  (higher is better -&gt;)</text>'
      % (PY0 + PH / 2, COL["mut"]))

    # Ideal corner (find=1, fp=0): top-left
    ix, iy = sx(0), sy(1.0)
    star = "%.1f,%.1f %.1f,%.1f %.1f,%.1f %.1f,%.1f %.1f,%.1f" % (
        ix, iy - 9, ix + 2.6, iy - 2.6, ix + 9, iy, ix + 2.6, iy + 2.6, ix, iy + 9)
    a('<polygon points="%s %.1f,%.1f %.1f,%.1f %.1f,%.1f" fill="%s" opacity="0.95"/>'
      % (star, ix - 2.6, iy + 2.6, ix - 9, iy, ix - 2.6, iy - 2.6, COL["ideal"]))
    a('<text x="%.1f" y="%.1f" fill="%s" font-size="11.5" font-weight="600">Ideal detector</text>'
      % (ix + 12, iy + 4, COL["ideal"]))
    a('<text x="%.1f" y="%.1f" fill="%s" font-size="10">find 100%% / fp 0%%</text>'
      % (ix + 12, iy + 18, COL["dim"]))

    # Detector points + legend
    lx, ly = PX0 + PW + 22, PY0 + 8
    a('<text x="%.1f" y="%.1f" fill="%s" font-size="12" font-weight="600">Detectors</text>'
      % (lx, ly, COL["ink"]))
    ly += 10
    for i, r in enumerate(lb):
        o = r["overall"]
        col = POINT_COLORS[i % len(POINT_COLORS)]
        x, y = sx(o["false_positive_rate"]), sy(o["find_rate"])
        a('<circle cx="%.1f" cy="%.1f" r="7" fill="%s" stroke="%s" stroke-width="1.5"/>'
          % (x, y, col, COL["bg"]))
        a('<text x="%.1f" y="%.1f" fill="%s" font-size="10.5" text-anchor="middle" font-weight="700">%d</text>'
          % (x, y + 3.5, COL["bg"], r.get("rank", i + 1)))
        # Legend row
        ry = ly + 18 + i * 34
        a('<circle cx="%.1f" cy="%.1f" r="6" fill="%s"/>' % (lx + 6, ry - 4, col))
        a('<text x="%.1f" y="%.1f" fill="%s" font-size="11.5" font-weight="600">%s. %s</text>'
          % (lx + 18, ry, COL["ink"], r.get("rank", i + 1), esc(r["detector"]["name"])))
        a('<text x="%.1f" y="%.1f" fill="%s" font-size="10">find %s / fp %s / F1 %s</text>'
          % (lx + 18, ry + 14, COL["mut"],
             _pct(o["find_rate"]), _pct(o["false_positive_rate"]),
             ("%.2f" % o["f1"])))

    a('<text x="%d" y="%d" fill="%s" font-size="10">VERA fixture set, %d cases. Both baselines published to be beaten.</text>'
      % (PX0, MT - 14, COL["dim"], data["fixture_set"]["n_cases"]))
    a('</svg>')
    return "\n".join(parts)


def _pct(x):
    return "-" if x is None else ("%.1f%%" % (x * 100))


def main():
    data = json.load(open(DATA))
    svg = build_svg(data)
    out = os.path.join(SITE, "fig-find-vs-fp.svg")
    with open(out, "w") as fh:
        fh.write(svg)
    print("wrote", os.path.relpath(out, os.path.dirname(HERE)))


if __name__ == "__main__":
    main()
