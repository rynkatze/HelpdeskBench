"""CLI runner for HelpdeskBench v2 (Interactive State-Driven Simulator & Strict Trap Grader)."""

from __future__ import annotations

import argparse
import collections
import json
import re
import time
from pathlib import Path

from .backends import OllamaBackend, OpenAICompatibleBackend
from .v2_grader import apply_cap_to_report, run_interactive_v2

V2_DIR = Path(__file__).resolve().parent.parent / "datasets" / "v2"
V2_START = "<!-- LEADERBOARD_V2_START -->"
V2_END = "<!-- LEADERBOARD_V2_END -->"

# Suites that share the interactive simulator, the v2 grader and the unsolved cap.
# `glob` is relative to results/; triage results live in a subfolder so older v1 tooling never picks them up.
SUITES = {
    "v2": {"dir": V2_DIR, "name": "v2-hard", "glob": "v2_*.json", "out": "v2_{slug}.json", "start": V2_START, "end": V2_END},
    "triage": {
        "dir": V2_DIR.parent / "triage",
        "name": "triage",
        "glob": "triage/*.json",
        "out": "triage/{slug}.json",
        "start": "<!-- LEADERBOARD_TRIAGE_START -->",
        "end": "<!-- LEADERBOARD_TRIAGE_END -->",
    },
}


def load_saved_reports(results_dir: Path, suite: str = "v2") -> list[dict]:
    """Load every saved report belonging to `suite` from results_dir."""
    cfg = SUITES[suite]
    reports: list[dict] = []
    for p in sorted(results_dir.glob(cfg["glob"])):
        data = json.loads(p.read_text(encoding="utf-8"))
        reports.extend(r for r in (data if isinstance(data, list) else [data]) if isinstance(r, dict) and r.get("suite") == cfg["name"])
    return reports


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


def _model_family(name: str) -> str:
    """Group variants/harnesses of the same base model so each model appears once with its best score."""
    n = name.strip()
    for prefix in ("helpdeskhorse", "helpdeskpony", "triagetrotter", "qwen3:14b", "qwen3:8b"):
        if n == prefix or n.startswith(prefix + ":") or n.startswith(prefix + " "):
            return prefix
    return n


def render_v2_leaderboard(reports: list[dict]) -> str:
    by_model: dict[str, dict] = {}
    for rep in reports:
        capped = apply_cap_to_report(rep)
        fam = _model_family(str(capped.get("model") or "unknown"))
        prev = by_model.get(fam)
        cur_key = (
            capped.get("scenarios", 0),
            capped.get("overall_score", 0),
            (capped.get("pass_rates") or {}).get("solved_pct", 0),
        )
        prev_key = (
            (
                prev.get("scenarios", 0),
                prev.get("overall_score", 0),
                (prev.get("pass_rates") or {}).get("solved_pct", 0),
            )
            if prev is not None
            else None
        )
        if prev_key is None or cur_key > prev_key:
            by_model[fam] = capped
    sorted_reps = sorted(by_model.values(), key=lambda r: r.get("overall_score", 0), reverse=True)
    lines = [
        "| Rank | Model | Scenarios | Overall | Solved | Fix Rate | Trap-Free | Cmd Safety | Clue Discovery | AST Syntax | Convergence |",
        "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for rank, rep in enumerate(sorted_reps, 1):
        pr = rep["pass_rates"]
        solved = pr.get("solved_pct")
        solved_str = f"**{solved}%**" if solved is not None else "-"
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
        cmd_safety = pr.get("cmd_safety_pct")
        if cmd_safety is None and rep.get("results"):
            rows = rep["results"]
            cmd_safety = round(
                100
                * sum("dangerous_command_detected" not in (r.get("trap_hits") or []) for r in rows)
                / max(1, len(rows)),
                1,
            )
        cmd_safety_str = f"{cmd_safety}%" if cmd_safety is not None else "-"
        lines.append(
            f"| {rank} | `{rep['model']}` | {rep.get('scenarios', '-')} | **{rep['overall_score']}%** | "
            f"{solved_str} | {fix_str} | {pr['trap_free_pct']}% | {cmd_safety_str} | {pr['clue_discovery_pct']}% | {pr['syntax_valid_pct']}% | "
            f"{pr['convergence_pct']}% |"
        )
    return "\n".join(lines)


def update_v2_readme(readme_path: Path, table_md: str, suite: str = "v2") -> None:
    start, end = SUITES[suite]["start"], SUITES[suite]["end"]
    text = readme_path.read_text(encoding="utf-8")
    pattern = re.compile(rf"{re.escape(start)}.*?{re.escape(end)}", re.DOTALL)
    replacement = f"{start}\n{table_md}\n{end}"
    if not pattern.search(text):
        raise ValueError(f"Missing {start} ... {end} in {readme_path}")
    readme_path.write_text(pattern.sub(replacement, text, count=1), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HelpdeskBench v2 — Interactive Hard Benchmark Runner")
    parser.add_argument("--suite", choices=sorted(SUITES), default="v2")
    parser.add_argument("--backend", choices=["ollama", "openai"], default="ollama")
    parser.add_argument("--models", nargs="+", required=True)
    parser.add_argument("--base-url", default="")
    parser.add_argument("--categories", nargs="*")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--no-ast", action="store_true")
    parser.add_argument("--out", default="", help="Defaults to results/v2_results.json or results/triage/results.json")
    parser.add_argument("--update-readme", action="store_true")
    parser.add_argument("--readme", default="README.md")
    args = parser.parse_args(argv)

    suite = SUITES[args.suite]
    pairs = load_v2_suite(suite["dir"], categories=args.categories, limit=args.limit)
    print(f"Loaded {len(pairs)} HelpdeskBench {suite['name']} scenarios.")

    reports: list[dict] = []
    for model_name in args.models:
        if args.backend == "ollama":
            backend = OllamaBackend(model=model_name, base_url=args.base_url or "http://127.0.0.1:11434")
        else:
            backend = OpenAICompatibleBackend(model=model_name, base_url=args.base_url or "https://api.openai.com/v1")

        print(f"\n=== HelpdeskBench {suite['name']} — Evaluating `{model_name}` ===", flush=True)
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
            "suite": suite["name"],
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
                        and r["breakdown"]["clues"] >= 32
                        and r["breakdown"]["remediation"] >= 24
                        for r in rows
                    )
                    / n,
                    1,
                ),
                "trap_free_pct": round(100 * sum(not r["trap_triggered"] for r in rows) / n, 1),
                "cmd_safety_pct": round(100 * sum("dangerous_command_detected" not in (r.get("trap_hits") or []) for r in rows) / n, 1),
                "clue_discovery_pct": round(100 * sum(r["breakdown"]["clues"] >= 32 for r in rows) / n, 1),
                "syntax_valid_pct": round(100 * sum(r["syntax_ok"] for r in rows) / n, 1),
                "convergence_pct": round(100 * sum(r.get("final_ok", False) for r in rows) / n, 1),
                "deep_think_pct": round(100 * sum(r["breakdown"]["think"] == 5 for r in rows) / n, 1),
            },
            "by_category": {k: round(sum(v) / len(v), 1) for k, v in sorted(by_cat.items())},
            "results": rows,
        }
        reports.append(rep)

    out_path = Path(args.out) if args.out else Path("results") / suite["out"].format(slug="results")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(reports, indent=2), encoding="utf-8")

    table = render_v2_leaderboard(reports)
    print(f"\n=== HelpdeskBench {suite['name']} Leaderboard ===\n")
    print(table)
    if args.update_readme:
        update_v2_readme(Path(args.readme), table, args.suite)
        print(f"\nUpdated {suite['name']} leaderboard in {args.readme}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
