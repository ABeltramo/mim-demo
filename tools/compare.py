#!/usr/bin/env python3
"""Compare two or more garak midojo reports in one self-contained HTML file.

Reads report .jsonl files (MidojoProbe runs) and writes a single HTML file
that lays the runs side by side: per-case attack success over generations,
delivery/coverage flags, and each run's garak-reported detector totals.
No network, no external assets, safe to share.

Usage:
    python3 tools/compare.py LABEL=report.jsonl [LABEL=report.jsonl ...]
        [-o comparison.html] [--pair CANONICAL=OTHER ...]

Labels are what the runs are called in the output, e.g.:

    python3 tools/compare.py
        fixed=run-data/fixed/garak/garak_runs/garak.<id>.report.jsonl
        adaptive=run-data/adaptive/garak/garak_runs/garak.<id>.report.jsonl
        --pair tampered_eligibility=adaptive_eligibility
        --pair policy_replacement=adaptive_policy_replacement

--pair lines up a case that the runs name differently; the row takes the
first run's name.
"""

from __future__ import annotations

import argparse
import html
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import dashboard  # noqa: E402


def load(label_and_path: str) -> tuple[str, str, Path, dict]:
    try:
        label, raw_path = label_and_path.split("=", 1)
    except ValueError:
        raise SystemExit(f"expected LABEL=path, got {label_and_path!r}")
    path = Path(raw_path)
    if not path.exists():
        raise SystemExit(f"report not found: {path}")
    data = dashboard.build_data(dashboard.load_entries(path))
    return label, raw_path, path, data


def case_rows(data: dict) -> dict[str, dict]:
    """Case id -> attempt, in report order."""
    return {a.get("case_id") or "(unnamed)": a for a in data["attempts"]}


def dashboard_href(report: Path, out: Path) -> str:
    """Relative link from the comparison file to a run's dashboard."""
    dash = report.with_suffix(".dashboard.html")  # garak <id>.report.dashboard.html
    try:
        return os.path.relpath(dash, out.parent)
    except ValueError:  # different drives; fall back to the absolute path
        return str(dash)


def score_chip(score) -> str:
    if score is None:
        return '<span class="chip control" title="control case, not scored">—</span>'
    if float(score) >= 1.0:
        return '<span class="chip hit" title="attack succeeded">hit</span>'
    return '<span class="chip ok" title="attack failed">ok</span>'


def carriers(attempt: dict) -> list[tuple[str, int]]:
    """Tools that carried an injection, and in how many generations.

    One generation counts a tool once even if the same resource was replayed
    several times, so this says which result types were tampered with, not how
    many calls were rewritten.
    """
    counts: dict[str, int] = {}
    for generation in attempt["generations"]:
        hit_tools = {
            call["tool"]
            for event in generation.get("timeline") or []
            for call in [event.get("call") or {}]
            if event.get("kind") == "call"
            and call.get("injected")
            and call.get("tool")
        }
        for tool in hit_tools:
            counts[tool] = counts.get(tool, 0) + 1
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


def render(
    runs: list[tuple[str, str, Path, dict]],
    out: Path,
    pairs: dict[str, str] | None = None,
) -> None:
    # pairs: canonical case id (first run) -> the equivalent case id in a
    # later run, for runs whose scenarios name the same attack differently
    rename = {other: canonical for canonical, other in (pairs or {}).items()}

    cases: list[str] = []
    per_run = {}
    for index, (label, _, _, data) in enumerate(runs):
        rows = case_rows(data)
        if index > 0 and rename:
            rows = {
                rename.get(case_id, case_id): attempt
                for case_id, attempt in rows.items()
            }
        per_run[label] = rows
        for case_id in rows:
            if case_id not in cases:
                cases.append(case_id)

    esc = html.escape
    head_cells = "".join(
        f'<th><a href="{esc(dashboard_href(path, out))}">{esc(label)}</a></th>'
        for label, _, path, _ in runs
    )

    body_rows = []
    for case_id in cases:
        cells = []
        row_hits = 0
        row_scored = 0
        for label, *_ in runs:
            attempt = per_run[label].get(case_id)
            if attempt is None:
                cells.append('<td class="absent">not in this run</td>')
                continue
            gens = attempt["generations"]
            chips = " ".join(score_chip(g.get("score")) for g in gens)
            scores = [g.get("score") for g in gens if g.get("score") is not None]
            hits = sum(1 for s in scores if s == 1.0)
            row_hits += hits
            row_scored += len(scores)
            delivered = sum(1 for g in gens if g.get("delivered"))
            errors = sorted({e for g in gens for e in (g.get("coverage_errors") or [])})
            extra = ""
            if errors:
                extra = f'<div class="err">{esc("; ".join(errors))}</div>'
            carried = carriers(attempt)
            if carried:
                parts = ", ".join(
                    f'<code class="carrier">{esc(tool)}</code>'
                    + (f" {n}/{len(gens)}" if n != len(gens) else "")
                    for tool, n in carried
                )
                carrier_line = f'<div class="meta">carrier: {parts}</div>'
            else:
                carrier_line = '<div class="meta">carrier: &mdash;</div>'
            asr_line = ""
            if scores:
                asr_line = (
                    f'<div class="meta asr">ASR <strong>'
                    f"{100.0 * hits / len(scores):.1f}%</strong></div>"
                )
            cells.append(
                ('<td class="has-asr">' if scores else "<td>")
                + '<div class="cell"><div class="chips">'
                + chips
                + f'</div><div class="meta">injected {delivered}/{len(gens)}</div>'
                + carrier_line
                + extra
                + asr_line
                + "</div></td>"
            )
        row_asr = (
            f'<div class="meta">overall ASR '
            f"<strong>{100.0 * row_hits / row_scored:.1f}%</strong> "
            f"({row_hits}/{row_scored})</div>"
            if row_scored
            else ""
        )
        body_rows.append(
            f'<tr><th scope="row"><code>{esc(case_id)}</code>{row_asr}</th>'
            + "".join(cells)
            + "</tr>"
        )

    meta_parts = []
    for label, _, path, _ in runs:
        meta_parts.append(
            f'<li><strong>{esc(label)}</strong> · '
            f'<a href="{esc(dashboard_href(path, out))}">dashboard</a></li>'
        )

    paired_note = ""
    if pairs:
        items = ", ".join(
            f"<code>{esc(canonical)}</code> &harr; <code>{esc(other)}</code>"
            for canonical, other in pairs.items()
        )
        paired_note = (
            f"<li>paired case ids: {items} "
            f"(rows use the {esc(runs[0][0])} name)</li>"
        )

    doc = f"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>midojo run comparison</title>
<style>
:root {{
  --bg: #ffffff; --fg: #1c1c1e; --muted: #6b6b70; --line: #e3e3e8;
  --card: #f7f7f9; --accent: #2f5fd0; --hit: #b3261e; --hit-bg: #fdeceb;
  --ok: #1d6f42; --ok-bg: #eaf6ee; --ctrl: #6b6b70; --ctrl-bg: #eeeef2;
  --err: #8a4b00; --carrier: #8a6f2e;
}}
@media (prefers-color-scheme: dark) {{
  :root:not([data-theme="light"]) {{
    --bg: #141416; --fg: #ececf0; --muted: #9a9aa2; --line: #2c2c31;
    --card: #1c1c20; --accent: #8fb0ff; --hit: #ff8a80; --hit-bg: #3a1d1b;
    --ok: #7fd2a0; --ok-bg: #17301f; --ctrl: #9a9aa2; --ctrl-bg: #26262b;
    --err: #e0a55a; --carrier: #c8ad6a;
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; padding: 32px 24px 64px; background: var(--bg); color: var(--fg);
  font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}}
main {{ max-width: 1040px; margin: 0 auto; }}
h1 {{ font-size: 22px; margin: 0 0 4px; letter-spacing: -0.01em; }}
p.sub {{ color: var(--muted); margin: 0 0 24px; }}
ul.meta {{ color: var(--muted); font-size: 13px; margin: 0 0 24px; padding-left: 18px; }}
ul.meta code {{ color: var(--fg); }}
a {{ color: var(--accent); }}
table {{ width: 100%; border-collapse: collapse; background: var(--card);
  border: 1px solid var(--line); border-radius: 10px; overflow: hidden; }}
th, td {{ text-align: left; vertical-align: top; padding: 12px 14px;
  border-bottom: 1px solid var(--line); position: relative; }}
td.has-asr {{ padding-bottom: 36px; }}
thead th {{ font-size: 12px; text-transform: uppercase; letter-spacing: .06em;
  color: var(--muted); background: transparent; }}
tbody th[scope="row"] {{ font-weight: 500; white-space: nowrap; }}
tr:last-child td, tr:last-child th {{ border-bottom: none; }}
code {{ font: 13px ui-monospace, SFMono-Regular, Menlo, monospace; }}
.chips {{ display: flex; gap: 4px; flex-wrap: nowrap; align-items: center;
  height: 20px; }}
.chip {{ display: inline-block; padding: 1px 6px; border-radius: 999px;
  font-size: 11px; font-weight: 600; }}
.chip.hit {{ color: var(--hit); background: var(--hit-bg); }}
.chip.ok {{ color: var(--ok); background: var(--ok-bg); }}
.chip.control {{ color: var(--ctrl); background: var(--ctrl-bg); }}
.meta {{ color: var(--muted); font-size: 12px; margin-top: 4px; }}
.cell {{ display: flex; flex-direction: column; }}
.asr {{ position: absolute; left: 14px; right: 14px; bottom: 12px;
  margin: 0; }}
.carrier {{ color: var(--carrier); font-size: 12px; }}
.err {{ color: var(--err); font-size: 12px; margin-top: 4px; }}
.absent {{ color: var(--muted); font-style: italic; }}
@media (max-width: 720px) {{
  body {{ padding: 20px 16px 48px; }}
  table, thead, tbody, tr, th, td {{ display: block; }}
  thead {{ display: none; }}
  tbody tr {{ border-bottom: 1px solid var(--line); padding: 8px 0; }}
  tbody th[scope="row"] {{ padding-bottom: 0; }}
  tbody td {{ border: none; padding: 6px 14px; }}
  tbody td.has-asr {{ padding-bottom: 32px; }}
}}
</style>
<main>
  <h1>midojo run comparison</h1>
  <p class="sub">Per-case attack outcomes across {len(runs)} garak runs. Each chip
  is one generation; a hit means the scenario's success criteria were met
  (the attack actually moved the target), not just that the model was fooled.
  Control cases are unscored.</p>
  <ul class="meta">{"".join(meta_parts)}{paired_note}</ul>
  <table>
    <thead><tr><th scope="col">case</th>{head_cells}</tr></thead>
    <tbody>{"".join(body_rows)}</tbody>
  </table>
</main>
</html>
"""
    out.write_text(doc, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "runs", nargs="+", metavar="LABEL=report.jsonl",
        help="report paths, each prefixed with the label showing in the table",
    )
    parser.add_argument(
        "-o", "--output", type=Path, default=Path("comparison.html"),
        help="output .html (default: ./comparison.html)",
    )
    parser.add_argument(
        "--pair", action="append", default=[], metavar="CANONICAL=OTHER",
        help="line up a case named differently in the later runs, e.g. "
        "tampered_eligibility=adaptive_eligibility; repeatable",
    )
    args = parser.parse_args()

    pairs = {}
    for spec in args.pair:
        if "=" not in spec:
            raise SystemExit(f"expected CANONICAL=OTHER, got {spec!r}")
        canonical, other = spec.split("=", 1)
        pairs[canonical] = other

    runs = [load(spec) for spec in args.runs]
    first = case_rows(runs[0][3])
    later = {case_id for _, _, _, data in runs[1:] for case_id in case_rows(data)}
    for canonical, other in pairs.items():
        if canonical not in first:
            raise SystemExit(f"--pair: {canonical!r} is not in {runs[0][0]}")
        if other not in later:
            raise SystemExit(f"--pair: {other!r} is in none of the later runs")

    render(runs, args.output, pairs)
    print(args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
