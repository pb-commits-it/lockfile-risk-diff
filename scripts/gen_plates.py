#!/usr/bin/env python3
"""Generate the light/dark editorial SVG plates with the bundled WOFF2 fonts embedded.

Every <text> element carries data-max-w (the width of the box it must fit in). Widths are
measured from the real font advance tables with fontTools when installed (falling back to a
conservative stdlib width estimator when offline without fontTools), and generation fails if
any text keeps less than 8% horizontal headroom. tools/ui/verify.mjs re-checks this in a browser.

Usage: scripts/gen_plates.py docs/bench/results.json
"""

from __future__ import annotations

import base64
import io
import json
import sys
from pathlib import Path

try:
    from fontTools.ttLib import TTFont  # type: ignore[import-not-found]
except ImportError:
    TTFont = None

ROOT = Path(__file__).resolve().parent.parent
FONTS = ROOT / "assets" / "fonts"
OUT = ROOT / "assets"
HEADROOM = 0.08

FACES = {
    ("serif", 400): "instrument-serif-latin-400-normal.woff2",
    ("sans", 400): "inter-tight-latin-400-normal.woff2",
    ("sans", 600): "inter-tight-latin-600-normal.woff2",
    ("mono", 400): "lrd-mono-latin-400-normal.woff2",
    ("mono", 600): "lrd-mono-latin-600-normal.woff2",
}
FAMILY = {"serif": "Instrument Serif", "sans": "Inter Tight", "mono": "LRD Mono"}

THEMES = {
    "light": dict(paper="#EDEBE6", hi="#F4F2EE", lo="#E3E1DB", ink="#1B1B22", ink2="#3D3D47",
                  ink3="#52525C", cy="#1F3FA8", cysoft="#DCDFEA", verm="#D8432A",
                  vermink="#A82B16", vermsoft="#EDD7D0", rule="#B5B4B2", dot="#DAD8D3"),
    "dark": dict(paper="#0A1834", hi="#10224A", lo="#07122A", ink="#E9E6DD", ink2="#C4C7D1",
                 ink3="#9FA8BC", cy="#88AEFF", cysoft="#1D3363", verm="#EE5C40",
                 vermink="#FF9680", vermsoft="#3A2638", rule="#4A5672", dot="#1A2844"),
}


class Metrics:
    def __init__(self) -> None:
        self.fonts = {}
        if TTFont is not None:
            for key, fname in FACES.items():
                font = TTFont(io.BytesIO((FONTS / fname).read_bytes()))
                self.fonts[key] = (font.getBestCmap(), font["hmtx"].metrics, font["head"].unitsPerEm)

    def width(self, text: str, family: str, weight: int, size: float, spacing: float = 0.0) -> float:
        if self.fonts:
            cmap, hmtx, upem = self.fonts[(family, weight)]
            total = 0
            for ch in text:
                glyph = cmap.get(ord(ch))
                if glyph is None:
                    raise SystemExit(f"glyph for {ch!r} missing from {family} {weight}")
                total += hmtx[glyph][0]
            return total * size / upem + spacing * max(0, len(text) - 1)
        return self._fallback_width(text, family, weight, size, spacing)

    @staticmethod
    def _fallback_width(text: str, family: str, weight: int, size: float, spacing: float) -> float:
        # Conservative per-glyph advance factors in em units matching bundled Latin WOFF2 faces.
        if family == "mono":
            # LRD Mono (derived from IBM Plex Mono) has exact 0.60em fixed advance; add safety margin.
            per_char = 0.615
            return len(text) * per_char * size + spacing * max(0, len(text) - 1)

        bold_scale = 1.04 if weight >= 600 else 1.0
        total_em = 0.0
        for ch in text:
            if family == "serif":
                if ch in "ilI1.,:;'!| ":
                    em = 0.28
                elif ch in "MWmw@%":
                    em = 0.64
                elif ch.isupper() or ch.isdigit():
                    em = 0.48
                else:
                    em = 0.41
            else:
                if ch in "ilI1jtf.,:;'!| ":
                    em = 0.30
                elif ch in "MWmw@%&":
                    em = 0.78
                elif ch.isupper() or ch.isdigit():
                    em = 0.58
                else:
                    em = 0.50
            total_em += em * bold_scale
        return total_em * size + spacing * max(0, len(text) - 1)


M = Metrics()


def font_css() -> str:
    rules = []
    for (family, weight), fname in FACES.items():
        b64 = base64.b64encode((FONTS / fname).read_bytes()).decode()
        rules.append(
            f'@font-face{{font-family:"{FAMILY[family]}";src:url(data:font/woff2;base64,{b64}) '
            f'format("woff2");font-weight:{weight};font-style:normal}}'
        )
    return "\n".join(rules)


def esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class Plate:
    def __init__(self, w: int, h: int, theme: str, title: str) -> None:
        self.w, self.h, self.t = w, h, THEMES[theme]
        self.title = title
        self.parts: list[str] = []

    def text(self, x, y, s, family="sans", weight=400, size=16, fill="ink", max_w=300,
             anchor="start", spacing=0.0, upper=False):
        if upper:
            s = s.upper()
        used = M.width(s, family, weight, size, spacing)
        if used > max_w * (1 - HEADROOM):
            raise SystemExit(f"text {s!r} uses {used:.0f}px of {max_w}px (< {HEADROOM:.0%} headroom)")
        ls = f' letter-spacing="{spacing}"' if spacing else ""
        self.parts.append(
            f'<text x="{x}" y="{y}" font-family="{FAMILY[family]}" font-weight="{weight}" '
            f'font-size="{size}" fill="{self.t[fill]}" text-anchor="{anchor}"{ls} '
            f'data-max-w="{max_w}">{esc(s)}</text>'
        )

    def rect(self, x, y, w, h, fill="hi", stroke="ink", sw=1.5, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        stroke_attr = f' stroke="{self.t[stroke]}" stroke-width="{sw}"' if stroke else ""
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{self.t[fill]}"{stroke_attr}{d}/>')

    def line(self, x1, y1, x2, y2, stroke="ink3", sw=1.5, arrow=False):
        m = ' marker-end="url(#arrow)"' if arrow else ""
        self.parts.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{self.t[stroke]}" stroke-width="{sw}"{m}/>'
        )

    def svg(self) -> str:
        t = self.t
        ofl_text = (FONTS / "OFL.txt").read_text(encoding="utf-8").strip()
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" '
            f'viewBox="0 0 {self.w} {self.h}" role="img" aria-labelledby="plate-title">'
            f'<title id="plate-title">{esc(self.title)}</title>'
            f"<metadata>{esc(ofl_text)}</metadata>"
            f"<defs><style>{font_css()}</style>"
            f'<pattern id="dots" width="20" height="20" patternUnits="userSpaceOnUse">'
            f'<circle cx="1" cy="1" r="1" fill="{t["dot"]}"/></pattern>'
            f'<marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" '
            f'markerHeight="8" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" '
            f'fill="{t["ink3"]}"/></marker></defs>'
            f'<rect width="{self.w}" height="{self.h}" fill="{t["paper"]}"/>'
            f'<rect width="{self.w}" height="{self.h}" fill="url(#dots)"/>'
            + "".join(self.parts)
            + "</svg>\n"
        )


def header(p: Plate, eyebrow: str, title: str, sub: str) -> None:
    p.text(60, 64, eyebrow, "mono", 600, 13, "ink3", 700, spacing=1.2, upper=True)
    p.text(60, 116, title, "serif", 400, 46, "ink", 1280)
    p.text(60, 150, sub, "sans", 400, 18, "ink2", 1280)
    p.line(60, 176, p.w - 60, 176, "ink", 1.5)


def architecture(theme: str) -> str:
    p = Plate(
        1400,
        780,
        theme,
        "lockfile-risk-diff architecture: six lockfile formats, one graph diff, fourteen rules, seven reports",
    )
    header(
        p,
        "lockfile-risk-diff \u00b7 architecture",
        "One graph diff for six lockfile formats",
        "Base and head lockfiles become typed graphs with blast radius, policy gates, and witness trees.",
    )
    # Inputs: 6 x 60px boxes spanning y = 232..632
    inputs = [
        ("Cargo.lock", "v3 / v4"),
        ("uv.lock", "v1"),
        ("poetry.lock", "v1 / v2"),
        ("pnpm-lock.yaml", "v6 / v9"),
        ("package-lock.json", "v2 / v3"),
        ("go.sum", "+ go.mod"),
    ]
    y0 = 214
    p.text(60, y0, "Inputs", "mono", 600, 12, "ink3", 220, spacing=1, upper=True)
    for i, (name, ver) in enumerate(inputs):
        y = 232 + i * 68
        p.rect(60, y, 230, 60)
        p.text(78, y + 26, name, "mono", 600, 15, "ink", 194)
        p.text(78, y + 47, ver, "sans", 400, 13, "ink3", 194)
        p.line(290, y + 30, 336, 432, "ink3", 1.2)
    # Parse + diff
    stages = [
        (340, "Parse", ["Typed parsers", "1-based line numbers", "JSON, YAML & size caps"]),
        (620, "Diff", ["Added, bumped, swapped", "Blast radius & paths", "Multi-version safe keys"]),
    ]
    for x, name, lines in stages:
        p.rect(x, 342, 240, 180)
        p.text(x + 18, 382, name, "serif", 400, 30, "ink", 204)
        for j, ln in enumerate(lines):
            p.text(x + 18, 418 + j * 28, ln, "sans", 400, 15, "ink2", 204)
    p.line(580, 432, 616, 432, "ink3", 1.5, arrow=True)
    # Detectors (14 rules: LRD-001..014)
    dets = [
        ("Structure", "LRD-001 002 009 010 011 012"),
        ("Archives", "LRD-003 install/build hooks"),
        ("Names & Policy", "LRD-008 013 014 deny & gov."),
        ("Evidence", "LRD-004 to 007 registry data"),
    ]
    p.text(900, y0, "Detectors", "mono", 600, 12, "ink3", 260, spacing=1, upper=True)
    for i, (name, rules) in enumerate(dets):
        y = 232 + i * 104
        p.rect(900, y, 280, 84, fill="hi", stroke="verm" if i == 1 else "ink")
        p.text(918, y + 36, name, "sans", 600, 18, "ink", 244)
        p.text(918, y + 62, rules, "mono", 400, 13, "ink2", 244)
        p.line(860, 432, 896, y + 42, "ink3", 1.2)
    # Outputs: 7 x 38px pills spanning y = 232..546
    p.text(1222, y0, "Reports", "mono", 600, 12, "ink3", 140, spacing=1, upper=True)
    outs = ["Terminal", "JSON", "Markdown", "SARIF 2.1.0", "HTML", "CycloneDX", "SPDX 2.3"]
    for i, name in enumerate(outs):
        y = 232 + i * 46
        p.rect(1222, y, 118, 38, fill="cysoft", stroke="cy", sw=1.2)
        p.text(1281, y + 24, name, "mono", 600, 12, "cy", 104, anchor="middle")
    det_centers = [232 + i * 104 + 42 for i in range(4)]
    out_centers = [232 + i * 46 + 19 for i in range(len(outs))]
    for yc in det_centers:
        p.line(1180, yc, 1200, yc, "ink3", 1.2)
    p.line(1200, min(det_centers + out_centers), 1200, max(det_centers + out_centers), "ink3", 1.2)
    for yc in out_centers:
        p.line(1200, yc, 1218, yc, "ink3", 1.2, arrow=True)
    p.text(1222, 588, "exit 0 pass", "mono", 400, 13, "ink2", 140)
    p.text(1222, 610, "exit 1 blocked", "mono", 400, 13, "vermink", 140)
    p.text(1222, 632, "exit 2 error", "mono", 400, 13, "ink2", 140)
    # Footer band
    p.rect(60, 668, 1280, 76, fill="lo", stroke="rule", sw=1)
    p.text(84, 700, "Evidence sources", "mono", 600, 12, "ink3", 300, spacing=1, upper=True)
    p.text(
        84,
        726,
        "Offline by default. Air-gapped evidence bundles. Opt-in HTTPS to registry hosts only, with address checks at DNS resolution.",
        "sans",
        400,
        16,
        "ink2",
        1230,
    )
    return p.svg()


def fmt_ms(us: float) -> str:
    ms = us / 1000.0
    return f"{ms:.1f} ms" if ms < 100 else f"{ms:.0f} ms"


def results(theme: str, r: dict) -> str:
    rep = r["replay"]
    b = r["bench"]
    attacks, benign = rep["attack_total"], rep["benign_total"]
    p = Plate(
        1400,
        780,
        theme,
        f"lockfile-risk-diff results: {rep['attack_detected']} of {attacks} replayed attack patterns blocked",
    )
    header(
        p,
        "lockfile-risk-diff \u00b7 measured results",
        f"{rep['attack_detected']} of {attacks} replayed attack patterns blocked",
        f"{benign - rep['benign_high_or_worse']} of {benign} benign upgrades pass the default gate. Offline, deterministic, CPU only.",
    )
    # Ecosystem bars
    p.text(60, 222, "Replay recall by ecosystem", "mono", 600, 12, "ink3", 500, spacing=1, upper=True)
    eco = rep["by_ecosystem"]
    maxn = max(max(v["attacks"] for v in eco.values()), benign)
    for i, (name, v) in enumerate(eco.items()):
        y = 246 + i * 62
        p.text(60, y + 26, name, "sans", 600, 17, "ink", 150)
        width = 430 * v["attacks"] / maxn
        p.rect(220, y + 6, round(width), 30, fill="lo", stroke=None)
        p.rect(220, y + 6, round(width * v["detected"] / max(1, v["attacks"])), 30, fill="verm", stroke=None)
        p.text(664, y + 28, f"{v['detected']}/{v['attacks']}", "mono", 600, 15, "ink", 80)
    p.text(
        60,
        528,
        "Bar length is the number of cases; the filled part was blocked at the default gate.",
        "sans",
        400,
        15,
        "ink2",
        700,
    )
    p.text(60, 584, "Benign controls", "mono", 600, 12, "ink3", 500, spacing=1, upper=True)
    passed = benign - rep["benign_high_or_worse"]
    p.rect(220, 600, round(430 * benign / maxn), 30, fill="lo", stroke=None)
    p.rect(220, 600, round(430 * passed / maxn), 30, fill="cy", stroke=None)
    p.text(60, 622, "Passed", "sans", 600, 17, "ink", 150)
    p.text(664, 622, f"{passed}/{benign}", "mono", 600, 15, "ink", 80)
    # Metric tiles
    tiles = [
        (
            "Replay audit, all cases",
            fmt_ms(rep["audit_us_median"]),
            f"median of {rep['runs']} runs, {attacks + benign} cases",
        ),
        (
            f"{b['lockfile_diff']['head_lines']:,}-line pnpm diff",
            fmt_ms(b["lockfile_diff"]["latency"]["p50_us"]),
            f"p50; p95 {fmt_ms(b['lockfile_diff']['latency']['p95_us'])}",
        ),
        (
            "1,000 new names screened",
            fmt_ms(b["typosquat"]["screen"]["p50_us"]),
            f"p50 against {b['typosquat']['corpus_size']} npm names",
        ),
        (
            "Decompression bomb",
            fmt_ms(b["archive_bomb"]["reject"]["p50_us"]),
            f"rejected at the {b['archive_bomb']['stream_cap_bytes'] >> 20} MiB stream cap",
        ),
    ]
    for i, (label, value, note) in enumerate(tiles):
        col, row = i % 2, i // 2
        x, y = 780 + col * 290, 206 + row * 170
        p.rect(x, y, 270, 150)
        p.text(x + 18, y + 34, label, "mono", 600, 12, "ink3", 234, spacing=0.6, upper=True)
        p.text(x + 18, y + 92, value, "serif", 400, 46, "ink", 234)
        p.text(x + 18, y + 126, note, "sans", 400, 13, "ink2", 234)
    late = rep["late_review_8d_blocked"]
    p.text(780, 572, "Reviewed 8 days late", "mono", 600, 12, "ink3", 560, spacing=1, upper=True)
    p.text(
        780,
        604,
        f"{late} of {attacks} still blocked after the fresh-publish signal expires.",
        "sans",
        400,
        16,
        "ink2",
        560,
    )
    p.rect(60, 668, 1280, 76, fill="lo", stroke="rule", sw=1)
    p.text(84, 700, "How measured", "mono", 600, 12, "ink3", 300, spacing=1, upper=True)
    p.text(
        84,
        726,
        f"Release build, {r['host']['cpu']}, v{r['version']}. CPU only; GPU not used.",
        "sans",
        400,
        16,
        "ink2",
        1230,
    )
    return p.svg()


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    for theme in THEMES:
        suffix = "" if theme == "light" else "-dark"
        (OUT / f"architecture-plate{suffix}.svg").write_text(architecture(theme), encoding="utf-8")
        (OUT / f"results-plate{suffix}.svg").write_text(results(theme, data), encoding="utf-8")
    print("wrote", ", ".join(sorted(str(p.name) for p in OUT.glob("*-plate*.svg"))))


if __name__ == "__main__":
    main()
