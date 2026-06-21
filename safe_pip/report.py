"""
safe-pip HTML report generator (v1.2)

Renders a single self-contained HTML file (no CDN/network dependencies —
this is a security tool's report, it should still open and render
correctly on an air-gapped CI runner) summarizing a `scan-file` / `batch`
run: a risk-distribution chart, a summary panel, and a full package table.
"""

from __future__ import annotations

import html
import time
from pathlib import Path
from typing import Optional


_DECISION_COLOR = {
    "INSTALL": "#3ddc97",
    "WARN":    "#ffb000",
    "BLOCK":   "#ff5d5d",
}
_DECISION_ICON = {
    "INSTALL": "&#10003;",  # check
    "WARN":    "&#9888;",   # warning triangle
    "BLOCK":   "&#10007;",  # cross
}


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""))


def _row_summary(results: list[dict]) -> dict:
    counts = {"INSTALL": 0, "WARN": 0, "BLOCK": 0}
    for r in results:
        d = (r.get("ai") or {}).get("decision", "INSTALL")
        counts[d] = counts.get(d, 0) + 1
    total = len(results) or 1
    return {
        "total": len(results),
        "counts": counts,
        "pct": {k: round(v * 100 / total, 1) for k, v in counts.items()},
    }


def _bar_segment(label: str, count: int, pct: float, color: str) -> str:
    if count == 0:
        return ""
    return (
        f'<div class="seg" style="flex-basis:{pct}%;background:{color}" '
        f'title="{label}: {count} ({pct}%)"></div>'
    )


def _package_row(r: dict) -> str:
    pkg   = r.get("package", "?")
    pypi  = r.get("pypi") or {}
    ai    = r.get("ai") or {}
    decision = ai.get("decision", "INSTALL")
    verdict  = ai.get("verdict", "LOW")
    score    = ai.get("score", 0)
    color = _DECISION_COLOR.get(decision, "#888")
    icon  = _DECISION_ICON.get(decision, "")
    version = pypi.get("version") or "?"
    reason  = ai.get("decision_reason") or ""
    replacement = ai.get("suggested_replacement")
    did_you_mean = (r.get("typo") or {}).get("similar_legit_package") \
        if (r.get("typo") or {}).get("likely_typosquat") else None

    note_bits = []
    if did_you_mean:
        note_bits.append(f'did you mean <strong>{_esc(did_you_mean)}</strong>?')
    if replacement:
        note_bits.append(f'suggested replacement: <strong>{_esc(replacement)}</strong>')
    note = " &middot; ".join(note_bits)

    return f"""
      <tr>
        <td class="pkg">{_esc(pkg)}</td>
        <td class="ver">{_esc(version)}</td>
        <td><span class="badge" style="background:{color}1a;color:{color};border-color:{color}55">
              {icon} {_esc(decision)}</span></td>
        <td class="verdict">{_esc(verdict)}</td>
        <td class="score">
          <div class="score-track"><div class="score-fill" style="width:{min(score,100)}%;background:{color}"></div></div>
          <span class="score-num">{_esc(score)}/100</span>
        </td>
        <td class="reason">{_esc(reason)}{f'<div class="note">{note}</div>' if note else ''}</td>
      </tr>"""


def render_html(source_file: str, results: list[dict]) -> str:
    """Build the full HTML document as a string."""
    summary = _row_summary(results)
    counts, pct = summary["counts"], summary["pct"]

    bar = "".join(
        _bar_segment(label, counts[label], pct[label], _DECISION_COLOR[label])
        for label in ("INSTALL", "WARN", "BLOCK")
    )

    rows = "".join(_package_row(r) for r in results)

    _STAT_LABELS = {"INSTALL": "Installed", "WARN": "Warned", "BLOCK": "Blocked"}
    stat_cards = "".join(f"""
      <div class="stat">
        <div class="stat-num" style="color:{_DECISION_COLOR[label]}">{counts[label]}</div>
        <div class="stat-label">{_STAT_LABELS[label]}</div>
      </div>""" for label in ("INSTALL", "WARN", "BLOCK"))

    safe_pct = pct["INSTALL"]
    generated = time.strftime("%Y-%m-%d %H:%M:%S")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>safe-pip report &middot; {_esc(source_file)}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
  :root {{
    --bg: #0b0e14;
    --panel: #131822;
    --border: #232a38;
    --text: #e7ecf3;
    --text-dim: #8b94a7;
    --accent: #ffb000;
    --mono: "SFMono-Regular", "JetBrains Mono", Consolas, "Liberation Mono", Menlo, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 48px 24px 80px;
    background: var(--bg); color: var(--text);
    font-family: var(--sans);
  }}
  .wrap {{ max-width: 920px; margin: 0 auto; }}
  .prompt {{
    font-family: var(--mono); color: var(--text-dim); font-size: 13px;
    margin-bottom: 8px; letter-spacing: 0.02em;
  }}
  .prompt .accent {{ color: var(--accent); }}
  h1 {{
    font-family: var(--mono); font-size: 22px; font-weight: 600;
    margin: 0 0 4px; color: var(--text);
  }}
  .sub {{ color: var(--text-dim); font-size: 13px; margin-bottom: 36px; }}

  .hero {{
    display: flex; align-items: baseline; gap: 14px; margin-bottom: 28px;
  }}
  .hero-num {{ font-size: 56px; font-weight: 700; font-family: var(--mono); line-height: 1; }}
  .hero-label {{ color: var(--text-dim); font-size: 14px; }}

  .stats {{ display: flex; gap: 1px; background: var(--border); border: 1px solid var(--border);
            border-radius: 10px; overflow: hidden; margin-bottom: 18px; }}
  .stat {{ flex: 1; background: var(--panel); padding: 18px 16px; text-align: center; }}
  .stat-num {{ font-family: var(--mono); font-size: 28px; font-weight: 700; }}
  .stat-label {{ color: var(--text-dim); font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; margin-top: 4px; }}

  .bar {{ display: flex; height: 10px; border-radius: 6px; overflow: hidden; background: var(--border); margin-bottom: 44px; }}
  .seg {{ height: 100%; }}

  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{
    text-align: left; font-family: var(--mono); font-weight: 600; font-size: 11px;
    text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-dim);
    padding: 0 12px 10px; border-bottom: 1px solid var(--border);
  }}
  td {{ padding: 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
  .pkg {{ font-family: var(--mono); font-weight: 600; white-space: nowrap; }}
  .ver {{ color: var(--text-dim); font-family: var(--mono); white-space: nowrap; }}
  .verdict {{ color: var(--text-dim); white-space: nowrap; }}
  .badge {{
    display: inline-block; padding: 3px 9px; border-radius: 20px; font-size: 12px;
    font-weight: 600; border: 1px solid; white-space: nowrap;
  }}
  .score {{ width: 140px; }}
  .score-track {{ width: 100px; height: 6px; border-radius: 4px; background: var(--border); overflow: hidden; display: inline-block; vertical-align: middle; }}
  .score-fill {{ height: 100%; }}
  .score-num {{ font-family: var(--mono); font-size: 11px; color: var(--text-dim); margin-left: 8px; }}
  .reason {{ color: var(--text-dim); max-width: 280px; }}
  .note {{ color: var(--accent); margin-top: 4px; font-size: 12px; }}

  footer {{ margin-top: 40px; color: var(--text-dim); font-size: 12px; font-family: var(--mono); }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="prompt">$ <span class="accent">safe-pip</span> scan-file {_esc(source_file)} --html</div>
    <h1>Dependency Risk Report</h1>
    <div class="sub">{_esc(source_file)} &middot; {summary["total"]} package(s) scanned &middot; generated {generated}</div>

    <div class="hero">
      <div class="hero-num" style="color:{_DECISION_COLOR['INSTALL']}">{safe_pct}%</div>
      <div class="hero-label">of scanned packages cleared for install</div>
    </div>

    <div class="stats">{stat_cards}</div>
    <div class="bar">{bar}</div>

    <table>
      <thead>
        <tr>
          <th>Package</th><th>Version</th><th>Decision</th><th>Verdict</th><th>Score</th><th>Reason</th>
        </tr>
      </thead>
      <tbody>{rows}
      </tbody>
    </table>

    <footer>Generated by safe-pip v1.2 &middot; offline report, no external network calls on view.</footer>
  </div>
</body>
</html>"""


def write_html_report(path: str, source_file: str, results: list[dict]) -> str:
    """Render and write the report to `path`. Returns the path written."""
    content = render_html(source_file, results)
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")
    return str(out)
