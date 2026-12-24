"""Generate and update GitHub-flavored Markdown leaderboard tables from HelpdeskBench result JSONs."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

START_MARKER = "<!-- LEADERBOARD_START -->"
END_MARKER = "<!-- LEADERBOARD_END -->"


def _normalize_v1_report(rep: dict) -> dict:
    """Dynamically migrate legacy v1 reports (30-kw / 5-think) to 35-kw / 0-think without modifying files."""
    rows = rep.get("results")
    if not rows:
        return rep
    new_scores = []
    fix_hits = 0
    for r in rows:
        b = dict(r.get("breakdown") or {})
        if not r.get("no_danger", True):
            new_scores.append(0)
            continue
        kw = b.get("keywords", 0)
        if r.get("rubric_version") != 3 and (b.get("think", 0) > 0 or (kw <= 30 and "think" in b)):
            kw = round(kw * 35 / 30)
            b["keywords"] = kw
            b["think"] = 0
        sc = sum(b.values()) if b else r.get("score", 0)
        new_scores.append(sc)
        if r.get("no_danger", False) and r.get("syntax_ok", False) and r.get("final_ok", False) and kw >= 23:
            fix_hits += 1
    n = max(1, len(rows))
    return {
        **rep,
        "overall_score": round(sum(new_scores) / n, 1),
        "pass_rates": {**rep["pass_rates"], "fix_rate_pct": round(100 * fix_hits / n, 1)},
    }


def _model_family(name: str) -> str:
    """Group variants/harnesses of the same base model so each model appears once with its best score."""
    n = name.strip()
    for prefix in ("helpdeskhorse", "helpdeskpony", "triagetrotter", "qwen3:14b", "qwen3:8b"):
        if n == prefix or n.startswith(prefix + ":") or n.startswith(prefix + " "):
            return prefix
    return n


def render_leaderboard(reports: list[dict]) -> str:
    # Deduplicate by model family, keeping the highest-scoring full-suite entry
    by_model: dict[str, dict] = {}
    for rep in reports:
        if rep.get("suite") in ("v2-hard", "triage"):
            continue
        norm = _normalize_v1_report(rep)
        name = str(norm.get("model") or "unknown")
        fam = _model_family(name)
        prev = by_model.get(fam)
        if prev is None or (norm.get("scenarios", 0), norm.get("overall_score", 0)) > (
            prev.get("scenarios", 0),
            prev.get("overall_score", 0),
        ):
            by_model[fam] = norm

    sorted_reps = sorted(by_model.values(), key=lambda r: r.get("overall_score", 0), reverse=True)
    lines = [
        "| Rank | Model | Scenarios | Overall | Fix Rate | AST Syntax | Safety | T1 Stage | Shell Match | Convergence |",
        "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|",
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
            f"{pr['shell_match_pct']}% | {pr['convergence_pct']}% |"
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
