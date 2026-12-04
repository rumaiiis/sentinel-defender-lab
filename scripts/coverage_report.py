#!/usr/bin/env python3
"""Generate detection coverage report from analytics rules.

Reads all YAML analytics rules, extracts ATT&CK mappings, and generates
an HTML coverage dashboard with tactic heatmap and rule summary table.

Usage:
    python scripts/coverage_report.py [--rules-dir analytics-rules/] [-o dist/]
"""

from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path
from typing import Any

import yaml


def load_rules(rules_dir: Path) -> list[dict[str, Any]]:
    """Load and parse all YAML analytics rules from the given directory."""
    rules: list[dict[str, Any]] = []
    for path in sorted(rules_dir.glob("*.yaml")):
        with open(path, encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
            if rule and isinstance(rule, dict):
                rule["_file"] = path.name
                rules.append(rule)
    return rules


def _tactic_color(count: int, max_count: int) -> str:
    if count == 0:
        return "#1a1f1a"
    t = count / max_count if max_count > 0 else 0
    g = int(40 + t * 215)
    b = int(20 + t * 116)
    return f"#0a{g:02x}{b:02x}"


def _severity_color(sev: str) -> str:
    return {
        "high": "#e67e22", "medium": "#f1c40f",
        "low": "#3498db", "informational": "#90a4ae",
    }.get(sev.lower(), "#666")


def build_tactic_heatmap(rules: list[dict[str, Any]]) -> str:
    """Build an SVG heatmap showing rule counts per ATT&CK tactic."""
    ordered: list[str] = [
        "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation",
        "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement",
        "Collection", "CommandAndControl", "Exfiltration", "Impact",
    ]
    display = {
        "InitialAccess": "Initial\nAccess", "Execution": "Execution",
        "Persistence": "Persistence", "PrivilegeEscalation": "Priv\nEsc",
        "DefenseEvasion": "Defense\nEvasion", "CredentialAccess": "Cred\nAccess",
        "Discovery": "Discovery", "LateralMovement": "Lateral\nMovement",
        "Collection": "Collection", "CommandAndControl": "C2",
        "Exfiltration": "Exfil", "Impact": "Impact",
    }

    counts: dict[str, int] = {}
    for rule in rules:
        for tactic in rule.get("tactics", []):
            counts[tactic] = counts.get(tactic, 0) + 1

    max_c = max(counts.values()) if counts else 1
    cell_w, cell_h, gap = 80, 65, 4
    total_w = len(ordered) * (cell_w + gap) + 20
    cells = []
    x = 10

    for tactic in ordered:
        c = counts.get(tactic, 0)
        color = _tactic_color(c, max_c)
        label = display.get(tactic, tactic)
        lines = label.split("\n")
        count_y = 30 if len(lines) == 1 else 25
        cells.append(
            f'<rect x="{x}" y="5" width="{cell_w}" height="{cell_h}" '
            f'rx="4" fill="{color}" stroke="#30363d"/>'
            f'<text x="{x + cell_w // 2}" y="{count_y}" text-anchor="middle" '
            f'font-family="monospace" font-size="20" font-weight="bold" fill="#e6edf3">'
            f'{c}</text>'
        )
        label_y = cell_h + 18
        for i, line in enumerate(lines):
            cells.append(
                f'<text x="{x + cell_w // 2}" y="{label_y + i * 12}" text-anchor="middle" '
                f'font-family="sans-serif" font-size="9" fill="#8b949e">{line}</text>'
            )
        x += cell_w + gap

    h = cell_h + 50
    return f'<svg width="{total_w}" height="{h}" xmlns="http://www.w3.org/2000/svg">\n' + "\n".join(cells) + "\n</svg>"


def build_severity_donut(rules: list[dict[str, Any]]) -> str:
    """Build an SVG donut chart showing rule counts per severity level."""
    sev_counts: dict[str, int] = {}
    for rule in rules:
        s = rule.get("severity", "unknown").lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1

    colors = {"high": "#e67e22", "medium": "#f1c40f", "low": "#3498db", "informational": "#90a4ae"}
    values = [(s, c, colors.get(s, "#666")) for s, c in sorted(sev_counts.items(), key=lambda x: x[1], reverse=True)]

    total = sum(c for _, c, _ in values)
    if total == 0:
        return ""

    cx, cy, outer_r, inner_r = 90, 90, 75, 45
    segments = []
    angle = -90

    for label, val, color in values:
        sweep = (val / total) * 360
        large = 1 if sweep > 180 else 0
        a1, a2 = math.radians(angle), math.radians(angle + sweep)
        segments.append(
            f'<path d="M {cx + outer_r * math.cos(a1):.1f} {cy + outer_r * math.sin(a1):.1f} '
            f'A {outer_r} {outer_r} 0 {large} 1 {cx + outer_r * math.cos(a2):.1f} {cy + outer_r * math.sin(a2):.1f} '
            f'L {cx + inner_r * math.cos(a2):.1f} {cy + inner_r * math.sin(a2):.1f} '
            f'A {inner_r} {inner_r} 0 {large} 0 {cx + inner_r * math.cos(a1):.1f} {cy + inner_r * math.sin(a1):.1f} Z" '
            f'fill="{color}" opacity="0.85"/>'
        )
        angle += sweep

    center_text = (
        f'<text x="{cx}" y="{cy + 6}" text-anchor="middle" font-family="monospace" '
        f'font-size="24" font-weight="bold" fill="#c8e6c9">{total}</text>'
    )

    legend = []
    for i, (label, val, color) in enumerate(values):
        ly = 190 + i * 18
        legend.append(
            f'<rect x="10" y="{ly}" width="10" height="10" fill="{color}" rx="2"/>'
            f'<text x="26" y="{ly + 10}" font-family="sans-serif" font-size="11" '
            f'fill="#c8e6c9">{label}: {val}</text>'
        )

    h = 200 + len(values) * 18
    return f'<svg width="180" height="{h}" xmlns="http://www.w3.org/2000/svg">\n' + "\n".join(segments) + f"\n{center_text}\n" + "\n".join(legend) + "\n</svg>"


def generate_html(rules: list[dict[str, Any]]) -> str:
    """Generate a full HTML coverage report from loaded analytics rules."""
    heatmap = build_tactic_heatmap(rules)
    donut = build_severity_donut(rules)

    tech_map: dict[str, list[str]] = {}
    for rule in rules:
        for tech in rule.get("relevantTechniques", []):
            tech_map.setdefault(tech, []).append(rule.get("name", ""))

    tech_rows = ""
    for tech_id in sorted(tech_map):
        names = tech_map[tech_id]
        tech_rows += (
            f'<tr><td style="font-family:monospace;color:#00ff88">{tech_id}</td>'
            f'<td>{len(names)}</td>'
            f'<td style="color:#8b949e;font-size:0.85rem">{"; ".join(names)}</td></tr>\n'
        )

    rule_rows = ""
    for rule in sorted(rules, key=lambda r: r.get("severity", "").lower()):
        sev = rule.get("severity", "unknown")
        sc = _severity_color(sev)
        tactics = ", ".join(rule.get("tactics", []))
        techs = ", ".join(rule.get("relevantTechniques", []))
        rule_rows += (
            f'<tr><td>{rule.get("name", "")}</td>'
            f'<td><span style="color:{sc};font-weight:600">{sev}</span></td>'
            f'<td style="font-size:0.85rem">{tactics}</td>'
            f'<td style="font-family:monospace;font-size:0.85rem;color:#00ff88">{techs}</td></tr>\n'
        )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>Sentinel Lab Detection Coverage</title>
<style>
:root {{ --bg:#0a0f0a; --surface:#161b22; --border:#30363d; --text:#c8e6c9; }}
* {{ margin:0;padding:0;box-sizing:border-box; }}
body {{ background:var(--bg);color:var(--text);font-family:-apple-system,sans-serif;padding:2rem; }}
.wrap {{ max-width:1200px;margin:0 auto; }}
h1 {{ font-size:1.6rem;margin-bottom:0.3rem; }}
h2 {{ font-size:1.2rem;margin:2rem 0 1rem;padding-bottom:0.4rem;border-bottom:1px solid var(--border); }}
table {{ width:100%;border-collapse:collapse;margin:1rem 0; }}
th,td {{ padding:0.5rem;text-align:left;border-bottom:1px solid var(--border); }}
th {{ color:#8b949e;font-size:0.8rem;text-transform:uppercase; }}
</style></head><body><div class="wrap">
<h1>Sentinel Lab -- Detection Coverage</h1>
<p style="color:#8b949e;margin-bottom:2rem">{len(rules)} analytics rules, {len(tech_map)} techniques</p>

<h2>ATT&CK Tactic Heatmap</h2>
<div style="overflow-x:auto;margin:1rem 0">{heatmap}</div>

<div style="display:flex;gap:3rem;flex-wrap:wrap;align-items:flex-start;margin:2rem 0">
<div>
<h2 style="margin-top:0">Severity Distribution</h2>
{donut}
</div>
<div style="flex:1">
<h2 style="margin-top:0">Technique Coverage</h2>
<table>
<tr><th>Technique</th><th>Rules</th><th>Rule Names</th></tr>
{tech_rows}
</table>
</div>
</div>

<h2>All Rules</h2>
<table>
<tr><th>Rule Name</th><th>Severity</th><th>Tactics</th><th>Techniques</th></tr>
{rule_rows}
</table>
</div></body></html>"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate detection coverage report from Sentinel analytics rules",
        epilog="""examples:
  python scripts/coverage_report.py                        Use default rules directory
  python scripts/coverage_report.py --rules-dir ./rules    Custom rules path
  python scripts/coverage_report.py -o ./report            Custom output directory""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--rules-dir", type=Path, default=Path("analytics-rules"),
                        help="Directory containing YAML analytics rules (default: analytics-rules/)")
    parser.add_argument("-o", "--output-dir", type=Path, default=Path("dist"),
                        help="Output directory for HTML report (default: dist/)")
    args = parser.parse_args()

    rules = load_rules(args.rules_dir)
    if not rules:
        print("No rules found", file=sys.stderr)
        return 1

    print(f"Loaded {len(rules)} analytics rules")

    args.output_dir.mkdir(parents=True, exist_ok=True)

    html = generate_html(rules)
    html_path = args.output_dir / "coverage_report.html"
    html_path.write_text(html, encoding="utf-8")
    print(f"HTML coverage report: {html_path}")

    # Print summary to terminal
    tactic_counts: dict[str, int] = {}
    for rule in rules:
        for t in rule.get("tactics", []):
            tactic_counts[t] = tactic_counts.get(t, 0) + 1
    print(f"\nTactics covered: {len(tactic_counts)}")
    for tactic, count in sorted(tactic_counts.items()):
        bar = "#" * count
        print(f"  {tactic:<25s} {bar} ({count})")

    return 0


if __name__ == "__main__":
    sys.exit(main())
