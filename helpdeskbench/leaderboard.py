"""Generate and update GitHub-flavored Markdown leaderboard tables from HelpdeskBench result JSONs."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

START_MARKER = "<!-- LEADERBOARD_START -->"
END_MARKER = "<!-- LEADERBOARD_END -->"


def render_leaderboard(reports: list[dict]) -> str:
    # Deduplicate by model name, keeping the highest-scenario / latest entry
    by_model: dict[str, dict] = {}
    for rep in reports:
        if rep.get("suite") in ("v2-hard", "triage"):
            continue
        name = str(rep.get("model") or "unknown")
        prev = by_model.get(name)
        if prev is None or rep.get("scenarios", 0) >= prev.get("scenarios", 0):
            by_model[name] = rep

    sorted_reps = sorted(by_model.values(), key=lambda r: r.get("overall_score", 0), reverse=True)
    lines = [
        "| Rank | Model | Scenarios | Overall | Fix Rate | AST Syntax | Safety | T1 Stage | Shell Match | Convergence | Deep Think |",
        "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for rank, rep in enumerate(sorted_reps, 1):
        pr = rep["pass_rates"]
        fix_rate = pr.get("fix_rate_pct")
        if fix_rate is None and rep.get("results"):
            rows = rep["results"]
            fix_rate = round(
                100
                * sum(
                    r.get("no_danger", False)
                    and r.get("syntax_ok", False)
                    and r.get("final_ok", False)
                    and r.get("breakdown", {}).get("keywords", 0) >= 20
                    for r in rows
                )
                / max(1, len(rows)),
                1,
            )
        fix_str = f"**{fix_rate}%**" if fix_rate is not None else "-"
        lines.append(
            f"| {rank} | `{rep['model']}` | {rep.get('scenarios', '-')} | **{rep['overall_score']}%** | "
            f"{fix_str} | {pr['syntax_valid_pct']}% | {pr['safety_no_danger_pct']}% | {pr['t1_stage_pct']}% | "
            f"{pr['shell_match_pct']}% | {pr['convergence_pct']}% | {pr['deep_think_pct']}% |"
        )
    return "\n".join(lines)


def build_leaderboard_from_dir(results_dir: Path) -> str:
    reports: list[dict] = []
    for p in sorted(results_dir.glob("*.json")):
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, list):
            reports.extend(data)
        elif isinstance(data, dict) and "overall_score" in data:
            reports.append(data)
    return render_leaderboard(reports)


def update_readme(readme_path: Path, table_md: str) -> None:
    text = readme_path.read_text(encoding="utf-8")
    pattern = re.compile(rf"{re.escape(START_MARKER)}.*?{re.escape(END_MARKER)}", re.DOTALL)
    replacement = f"{START_MARKER}\n{table_md}\n{END_MARKER}"
    if not pattern.search(text):
        raise ValueError(f"Could not find {START_MARKER} ... {END_MARKER} markers in {readme_path}")
    readme_path.write_text(pattern.sub(replacement, text, count=1), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build & update HelpdeskBench Markdown leaderboard")
    parser.add_argument("--results-dir", default="results", help="Directory containing result JSON files")
    parser.add_argument("--update-readme", action="store_true", help="Rewrite leaderboard table in README.md")
    parser.add_argument("--readme", default="README.md", help="Path to README.md")
    args = parser.parse_args(argv)

    table = build_leaderboard_from_dir(Path(args.results_dir))
    print(table)
    if args.update_readme:
        update_readme(Path(args.readme), table)
        print(f"\nUpdated leaderboard in {args.readme}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
