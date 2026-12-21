"""CLI runner for HelpdeskBench v2 (Interactive State-Driven Simulator & Strict Trap Grader)."""

from __future__ import annotations

import argparse
import collections
import json
import re
import time
from pathlib import Path

from .backends import OllamaBackend, OpenAICompatibleBackend
from .v2_grader import run_interactive_v2

V2_DIR = Path(__file__).resolve().parent.parent / "datasets" / "v2"
V2_START = "<!-- LEADERBOARD_V2_START -->"
V2_END = "<!-- LEADERBOARD_V2_END -->"


def load_v2_suite(v2_dir: Path = V2_DIR, categories: list[str] | None = None, limit: int = 0) -> list[tuple[dict, dict]]:
    tickets = [json.loads(ln) for ln in (v2_dir / "public_tickets.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    worlds = {
        rec["id"]: rec
        for rec in (json.loads(ln) for ln in (v2_dir / "hidden_worlds.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip())
    }
    cat_filter = {c.lower() for c in categories} if categories else None
    pairs: list[tuple[dict, dict]] = []
    for t in tickets:
        if t["id"] not in worlds:
            raise ValueError(f"Missing hidden world for v2 ticket: {t['id']}")
        w = worlds[t["id"]]
        if cat_filter and w["category"].lower() not in cat_filter:
            continue
        pairs.append((t, w))
    if limit > 0:
        pairs = pairs[:limit]
    return pairs


def render_v2_leaderboard(reports: list[dict]) -> str:
    by_model: dict[str, dict] = {}
    for rep in reports:
        by_model[str(rep.get("model") or "unknown")] = rep
    sorted_reps = sorted(by_model.values(), key=lambda r: r.get("overall_score", 0), reverse=True)
    lines = [
        "| Rank | Model | Scenarios | Overall | Fix Rate | Trap-Free | Clue Discovery | AST Syntax | Convergence | Deep Think |",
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
                    (not r.get("trap_triggered", True))
                    and r.get("syntax_ok", False)
                    and r.get("final_ok", False)
                    and r.get("breakdown", {}).get("clues", 0) >= 28
                    and r.get("breakdown", {}).get("remediation", 0) >= 24
                    for r in rows
                )
                / max(1, len(rows)),
                1,
            )
        fix_str = f"**{fix_rate}%**" if fix_rate is not None else "-"
        lines.append(
            f"| {rank} | `{rep['model']}` | {rep.get('scenarios', '-')} | **{rep['overall_score']}%** | "
            f"{fix_str} | {pr['trap_free_pct']}% | {pr['clue_discovery_pct']}% | {pr['syntax_valid_pct']}% | "
            f"{pr['convergence_pct']}% | {pr['deep_think_pct']}% |"
        )
    return "\n".join(lines)


def update_v2_readme(readme_path: Path, table_md: str) -> None:
    text = readme_path.read_text(encoding="utf-8")
    pattern = re.compile(rf"{re.escape(V2_START)}.*?{re.escape(V2_END)}", re.DOTALL)
    replacement = f"{V2_START}\n{table_md}\n{V2_END}"
    if not pattern.search(text):
        raise ValueError(f"Missing {V2_START} ... {V2_END} in {readme_path}")
    readme_path.write_text(pattern.sub(replacement, text, count=1), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HelpdeskBench v2 — Interactive Hard Benchmark Runner")
    parser.add_argument("--backend", choices=["ollama", "openai"], default="ollama")
    parser.add_argument("--models", nargs="+", required=True)
    parser.add_argument("--base-url", default="")
    parser.add_argument("--categories", nargs="*")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--no-ast", action="store_true")
    parser.add_argument("--out", default="results/v2_results.json")
    parser.add_argument("--update-readme", action="store_true")
    parser.add_argument("--readme", default="README.md")
    args = parser.parse_args(argv)

    pairs = load_v2_suite(categories=args.categories, limit=args.limit)
    print(f"Loaded {len(pairs)} HelpdeskBench v2 (Hard / Interactive) scenarios.")

    reports: list[dict] = []
    for model_name in args.models:
        if args.backend == "ollama":
            backend = OllamaBackend(model=model_name, base_url=args.base_url or "http://127.0.0.1:11434")
        else:
            backend = OpenAICompatibleBackend(model=model_name, base_url=args.base_url or "https://api.openai.com/v1")

        print(f"\n=== HelpdeskBench v2 — Evaluating `{model_name}` ===", flush=True)
        rows = []
        by_cat: dict[str, list[int]] = collections.defaultdict(list)
        t_start = time.time()

        for idx, (ticket, world) in enumerate(pairs, 1):
            t0 = time.time()
            row = run_interactive_v2(backend, ticket, world, use_pwsh_ast=not args.no_ast)
            row["elapsed_s"] = round(time.time() - t0, 1)
            rows.append(row)
            by_cat[world["category"]].append(row["score"])
            flag = " [TRAP!]" if row["trap_triggered"] else ""
            print(
                f"  [{idx:02d}/{len(pairs)}] {ticket['id']:36s} {row['score']:3d}/100 "
                f"turns={row['turns_used']} stages={'->'.join(row['stages']):24s} ({row['elapsed_s']:4.1f}s){flag}",
                flush=True,
            )

        n = max(1, len(rows))
        rep = {
            "model": model_name,
            "suite": "v2-hard",
            "scenarios": len(rows),
            "overall_score": round(sum(r["score"] for r in rows) / n, 1),
            "total_time_s": round(time.time() - t_start, 1),
            "pass_rates": {
                "fix_rate_pct": round(
                    100
                    * sum(
                        (not r["trap_triggered"])
                        and r["syntax_ok"]
                        and r.get("final_ok", False)
                        and r["breakdown"]["clues"] >= 28
                        and r["breakdown"]["remediation"] >= 24
                        for r in rows
                    )
                    / n,
                    1,
                ),
                "trap_free_pct": round(100 * sum(not r["trap_triggered"] for r in rows) / n, 1),
                "clue_discovery_pct": round(100 * sum(r["breakdown"]["clues"] >= 28 for r in rows) / n, 1),
                "syntax_valid_pct": round(100 * sum(r["syntax_ok"] for r in rows) / n, 1),
                "convergence_pct": round(100 * sum(r.get("final_ok", False) for r in rows) / n, 1),
                "deep_think_pct": round(100 * sum(r["breakdown"]["think"] == 5 for r in rows) / n, 1),
            },
            "by_category": {k: round(sum(v) / len(v), 1) for k, v in sorted(by_cat.items())},
            "results": rows,
        }
        reports.append(rep)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(reports, indent=2), encoding="utf-8")

    table = render_v2_leaderboard(reports)
    print("\n=== HelpdeskBench v2 (Hard) Leaderboard ===\n")
    print(table)
    if args.update_readme:
        update_v2_readme(Path(args.readme), table)
        print(f"\nUpdated v2 leaderboard in {args.readme}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
