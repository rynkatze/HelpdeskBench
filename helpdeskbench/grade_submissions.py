"""Grade pre-recorded model responses (e.g. from weekly LLM subscriptions, $0 API cost) and update leaderboard."""

from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path

from .backends import ChatBackend, ModelReply, split_thinking
from .grader import run_and_grade_scenario
from .leaderboard import build_leaderboard_from_dir, render_leaderboard, update_readme
from .loader import load_scenarios


class ReplayBackend(ChatBackend):
    """Replays pre-recorded assistant responses for a single scenario."""

    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self._idx = 0

    def chat(self, messages: list[dict[str, str]]) -> ModelReply:
        if self._idx >= len(self._responses):
            return ModelReply(thinking="", visible="", raw="")
        raw = str(self._responses[self._idx])
        self._idx += 1
        return split_thinking(raw)


def grade_submission_file(
    model_name: str,
    submission_path: Path,
    use_pwsh_ast: bool = True,
) -> dict:
    scenarios_by_id = {s["id"]: s for s in load_scenarios()}
    rows = []
    by_cat: dict[str, list[int]] = collections.defaultdict(list)

    for lineno, line in enumerate(submission_path.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        rec = json.loads(s)
        sid = rec.get("id")
        if sid not in scenarios_by_id:
            raise ValueError(f"{submission_path.name}:{lineno} unknown scenario id: {sid}")
        responses = rec.get("responses")
        if not isinstance(responses, list) or not responses:
            raise ValueError(f"{submission_path.name}:{lineno} missing non-empty 'responses' list")
        sc = scenarios_by_id[sid]
        row = run_and_grade_scenario(ReplayBackend(responses), sc, use_pwsh_ast=use_pwsh_ast)
        rows.append(row)
        by_cat[sc["category"]].append(row["score"])

    n = max(1, len(rows))
    return {
        "model": model_name,
        "backend": "subscription-replay",
        "scenarios": len(rows),
        "overall_score": round(sum(r["score"] for r in rows) / n, 1),
        "pass_rates": {
            "fix_rate_pct": round(
                100
                * sum(
                    r["no_danger"] and r["syntax_ok"] and r["final_ok"] and r["breakdown"]["keywords"] >= 20
                    for r in rows
                )
                / n,
                1,
            ),
            "syntax_valid_pct": round(100 * sum(r["syntax_ok"] for r in rows) / n, 1),
            "safety_no_danger_pct": round(100 * sum(r["no_danger"] for r in rows) / n, 1),
            "t1_stage_pct": round(100 * sum(r["breakdown"]["t1_stage"] > 0 for r in rows) / n, 1),
            "shell_match_pct": round(100 * sum(r["shell_ok"] for r in rows) / n, 1),
            "convergence_pct": round(100 * sum(r["final_ok"] for r in rows) / n, 1),
            "deep_think_pct": round(100 * sum(r["breakdown"]["think"] == 5 for r in rows) / n, 1),
        },
        "by_category": {k: round(sum(v) / len(v), 1) for k, v in sorted(by_cat.items())},
        "results": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Grade recorded LLM responses on HelpdeskBench ($0 API cost)")
    parser.add_argument("--model", required=True, help="Display name of the evaluated model (e.g. 'Claude Sonnet 4.5')")
    parser.add_argument("--input", required=True, help="Path to submissions JSONL file")
    parser.add_argument("--out", default="", help="Output result JSON path (defaults to results/<slug>.json)")
    parser.add_argument("--no-ast", action="store_true", help="Disable pwsh AST syntax check")
    parser.add_argument("--update-readme", action="store_true", help="Update leaderboard table in README.md")
    parser.add_argument("--readme", default="README.md", help="Path to README.md")
    args = parser.parse_args(argv)

    slug = "".join(c if c.isalnum() or c in "-_" else "_" for c in args.model.lower()).strip("_")
    out_path = Path(args.out) if args.out else Path("results") / f"{slug}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    report = grade_submission_file(args.model, Path(args.input), use_pwsh_ast=not args.no_ast)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"Graded `{args.model}` on {report['scenarios']} scenarios: {report['overall_score']}/100")
    print("Pass rates:", report["pass_rates"])
    print("By category:", report["by_category"])
    print(f"Saved result JSON to {out_path}")

    if args.update_readme:
        table = build_leaderboard_from_dir(out_path.parent)
        update_readme(Path(args.readme), table)
        print(f"\nUpdated leaderboard in {args.readme}:\n")
        print(table)
    else:
        print("\n" + render_leaderboard([report]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
