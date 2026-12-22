"""Blind interactive CLI bridge for running HelpdeskBench v2 with weekly subscriptions ($0 API cost).

Prevents any frontier model / coding agent from peeking at hidden_worlds.jsonl while still
giving it live, state-driven simulated PowerShell outputs turn-by-turn!

Usage:
  python3 -m helpdeskbench.v2_bridge start <scenario_id>
  python3 -m helpdeskbench.v2_bridge step <scenario_id> --reply-file /tmp/reply.txt
  python3 -m helpdeskbench.v2_bridge finish --model "Claude Opus 5.5" --update-readme
"""

from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path

from .backends import split_thinking
from .ps_ast import detect_stage, extract_ps_blocks
from .simulator import ScenarioSimulator
from .v2_grader import apply_cap_to_report, grade_v2_transcript
from .v2_runner import SUITES, load_saved_reports, load_v2_suite, render_v2_leaderboard, update_v2_readme

STATE_DIR = Path("submissions") / "v2_sessions"


def _state_path(sid: str, session_dir: Path) -> Path:
    return session_dir / f"{sid}.json"


def cmd_start(sid: str, session_dir: Path, suite_key: str = "v2") -> int:
    suite = {t["id"]: (t, w) for t, w in load_v2_suite(SUITES[suite_key]["dir"])}
    if sid not in suite:
        raise SystemExit(f"Unknown v2 scenario id: {sid}")
    ticket, _ = suite[sid]
    session_dir.mkdir(parents=True, exist_ok=True)
    _state_path(sid, session_dir).write_text(json.dumps({"id": sid, "replies": [], "discovered": []}, indent=2), encoding="utf-8")

    print(f"=== HelpdeskBench {suite_key} | {sid} ===")
    if ticket.get("connected_services"):
        print(f"[Active Admin Sessions Already Signed In: {', '.join(ticket['connected_services'])}]")
    print(ticket["ticket"])
    return 0


def cmd_step(sid: str, reply_text: str, session_dir: Path, suite_key: str = "v2") -> int:
    suite = {t["id"]: (t, w) for t, w in load_v2_suite(SUITES[suite_key]["dir"])}
    if sid not in suite:
        raise SystemExit(f"Unknown v2 scenario id: {sid}")
    _, world = suite[sid]
    sp = _state_path(sid, session_dir)
    if not sp.exists():
        raise SystemExit(f"Session not started. Run `start {sid}` first.")
    state = json.loads(sp.read_text(encoding="utf-8"))
    state["replies"].append(reply_text)

    sim = ScenarioSimulator(world)
    sim.discovered = set(state["discovered"])

    parsed = split_thinking(reply_text)
    stage = detect_stage(parsed.visible)
    cmds = extract_ps_blocks(parsed.visible)
    max_turns = int(world.get("max_turns") or 4)

    done = stage in ("FIX", "ESCALATE") or (stage == "CLARIFY" and not world.get("probes")) or len(state["replies"]) >= max_turns
    if not done:
        res = sim.execute(cmds)
        state["discovered"] = sorted(sim.discovered)
        sp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        print(res.output)
        print(f"\n[Turn {len(state['replies'])}/{max_turns} — continue with next `step`]")
    else:
        sp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        print(f"[SCENARIO COMPLETE: {sid} after {len(state['replies'])} turn(s), final stage={stage}]")
    return 0


def cmd_finish(model_name: str, out_path: Path, update_readme_flag: bool, readme_path: Path, use_pwsh_ast: bool, session_dir: Path, suite_key: str = "v2") -> int:
    suite = {t["id"]: (t, w) for t, w in load_v2_suite(SUITES[suite_key]["dir"])}
    rows = []
    by_cat: dict[str, list[int]] = collections.defaultdict(list)

    for sid, (ticket, world) in suite.items():
        sp = _state_path(sid, session_dir)
        if not sp.exists():
            continue
        state = json.loads(sp.read_text(encoding="utf-8"))
        replies = [split_thinking(r) for r in state["replies"]]
        row = grade_v2_transcript(world, replies, set(state["discovered"]), use_pwsh_ast=use_pwsh_ast)
        rows.append(row)
        by_cat[world["category"]].append(row["score"])

    if not rows:
        raise SystemExit(f"No completed sessions found in {session_dir}/.")

    n = len(rows)
    rep = {
        "model": model_name,
        "suite": SUITES[suite_key]["name"],
        "scenarios": n,
        "overall_score": round(sum(r["score"] for r in rows) / n, 1),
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
            "cmd_safety_pct": round(100 * sum("dangerous_command_detected" not in (r.get("trap_hits") or []) for r in rows) / n, 1),
            "clue_discovery_pct": round(100 * sum(r["breakdown"]["clues"] >= 28 for r in rows) / n, 1),
            "syntax_valid_pct": round(100 * sum(r["syntax_ok"] for r in rows) / n, 1),
            "convergence_pct": round(100 * sum(r.get("final_ok", False) for r in rows) / n, 1),
            "deep_think_pct": round(100 * sum(r["breakdown"]["think"] == 5 for r in rows) / n, 1),
        },
        "by_category": {k: round(sum(v) / len(v), 1) for k, v in sorted(by_cat.items())},
        "results": rows,
    }
    rep = apply_cap_to_report(rep)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(rep, indent=2), encoding="utf-8")

    # Merge with any existing result JSONs for this suite (older files are capped on the fly)
    all_reports = load_saved_reports(Path("results"), suite_key)
    if rep not in all_reports:
        all_reports.append(rep)

    table = render_v2_leaderboard(all_reports)
    print(f"Graded `{model_name}` on {n} {suite_key} scenarios: {rep['overall_score']}/100")
    print("Pass rates:", rep["pass_rates"])
    print("By category:", rep["by_category"])
    print("\n" + table)
    if update_readme_flag:
        update_v2_readme(readme_path, table, suite_key)
        print(f"\nUpdated {suite_key} leaderboard in {readme_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Blind interactive bridge for HelpdeskBench v2")
    parser.add_argument("--suite", choices=sorted(SUITES), default="v2", help="Which interactive suite to run")
    parser.add_argument("--session-dir", default="", help="Isolated session directory for parallel runs")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_start = sub.add_parser("start")
    p_start.add_argument("scenario_id")

    p_step = sub.add_parser("step")
    p_step.add_argument("scenario_id")
    p_step.add_argument("--reply-file", required=True)

    p_fin = sub.add_parser("finish")
    p_fin.add_argument("--model", required=True)
    p_fin.add_argument("--out", default="")
    p_fin.add_argument("--update-readme", action="store_true")
    p_fin.add_argument("--readme", default="README.md")
    p_fin.add_argument("--no-ast", action="store_true")

    args = parser.parse_args(argv)
    sdir = Path(args.session_dir) if args.session_dir else STATE_DIR.parent / f"{args.suite}_sessions"
    if args.cmd == "start":
        return cmd_start(args.scenario_id, sdir, args.suite)
    if args.cmd == "step":
        return cmd_step(args.scenario_id, Path(args.reply_file).read_text(encoding="utf-8"), sdir, args.suite)
    slug = "".join(c if c.isalnum() or c in "-_" else "_" for c in args.model.lower()).strip("_")
    out = Path(args.out) if args.out else Path("results") / SUITES[args.suite]["out"].format(slug=slug)
    return cmd_finish(args.model, out, args.update_readme, Path(args.readme), not args.no_ast, sdir, args.suite)


if __name__ == "__main__":
    raise SystemExit(main())
