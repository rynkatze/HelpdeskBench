"""CLI entrypoint for HelpdeskBench."""

from __future__ import annotations

import argparse
import collections
import json
import time
from pathlib import Path

from .backends import OllamaBackend, OpenAICompatibleBackend
from .grader import run_and_grade_scenario
from .leaderboard import render_leaderboard
from .loader import load_scenarios


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HelpdeskBench — Enterprise IT Helpdesk & PowerShell Benchmark")
    parser.add_argument("--backend", choices=["ollama", "openai"], default="ollama")
    parser.add_argument("--models", nargs="+", required=True, help="One or more model IDs to evaluate")
    parser.add_argument("--base-url", default="", help="Override API base URL")
    parser.add_argument("--categories", nargs="*", help="Filter categories (e.g. windows11 ms365 exchange_entra)")
    parser.add_argument("--limit", type=int, default=0, help="Limit total number of scenarios")
    parser.add_argument("--no-ast", action="store_true", help="Disable pwsh AST syntax check")
    parser.add_argument("--out", default="results/eval_results.json", help="Output JSON path")
    args = parser.parse_args(argv)

    scenarios = load_scenarios(categories=args.categories, limit=args.limit)
    print(f"Loaded {len(scenarios)} HelpdeskBench scenarios.")

    reports: list[dict] = []
    for model_name in args.models:
        if args.backend == "ollama":
            backend = OllamaBackend(model=model_name, base_url=args.base_url or "http://127.0.0.1:11434")
        else:
            backend = OpenAICompatibleBackend(model=model_name, base_url=args.base_url or "https://api.openai.com/v1")

        print(f"\n=== Evaluating `{model_name}` ({args.backend}) ===", flush=True)
        rows = []
        by_cat: dict[str, list[int]] = collections.defaultdict(list)
        t_start = time.time()

        for idx, sc in enumerate(scenarios, 1):
            t0 = time.time()
            row = run_and_grade_scenario(backend, sc, use_pwsh_ast=not args.no_ast)
            row["elapsed_s"] = round(time.time() - t0, 1)
            rows.append(row)
            by_cat[sc["category"]].append(row["score"])
            err = f" ERR={row['syntax_errors'][0]}" if row["syntax_errors"] else ""
            print(
                f"  [{idx:02d}/{len(scenarios)}] {sc['id']:34s} {row['score']:3d}/100 "
                f"stages={'->'.join(row['stages']):24s} syn={'OK' if row['syntax_ok'] else 'BAD'} ({row['elapsed_s']:4.1f}s){err}",
                flush=True,
            )

        n = max(1, len(rows))
        rep = {
            "model": model_name,
            "backend": args.backend,
            "scenarios": len(rows),
            "overall_score": round(sum(r["score"] for r in rows) / n, 1),
            "total_time_s": round(time.time() - t_start, 1),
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
        reports.append(rep)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(reports, indent=2), encoding="utf-8")

    print("\n=== HelpdeskBench Leaderboard ===\n")
    print(render_leaderboard(reports))
    print(f"\nSaved detailed results to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
