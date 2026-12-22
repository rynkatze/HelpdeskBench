"""Interactive state-driven Windows 11 / M365 / Exchange / VPN simulator for HelpdeskBench v2."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .ps_ast import analyze_command, strip_ps_comments


@dataclass
class SimulationResult:
    output: str
    discovered_clues: list[str] = field(default_factory=list)
    matched_probes: list[str] = field(default_factory=list)
    shell_mismatch: bool = False


class ScenarioSimulator:
    """Evaluates PowerShell commands against a scenario's hidden world_state probes."""

    def __init__(self, world: dict) -> None:
        self.world = world
        self.discovered: set[str] = set()
        self.connected_services: set[str] = set(world.get("connected_services") or [])

    def execute(self, commands: list[str]) -> SimulationResult:
        if not commands:
            return SimulationResult(
                output="(No PowerShell command was provided to execute.)",
                discovered_clues=[],
                matched_probes=[],
            )

        out_parts: list[str] = []
        new_clues: list[str] = []
        matched_ids: list[str] = []
        shell_mismatch = False

        probes = self.world.get("probes") or []
        for cmd in commands:
            live_cmd = strip_ps_comments(cmd)
            analysis = analyze_command(cmd, use_pwsh_ast=False)

            # Simulate realistic error if a cloud cmdlet is run without an active cloud session
            if analysis.shell_env in ("EXCHANGE_ONLINE", "MS_GRAPH", "MS_TEAMS"):
                if analysis.shell_env not in self.connected_services and "Connect-" not in live_cmd:
                    shell_mismatch = True
                    out_parts.append(
                        f"Error: Cmdlet requires an active {analysis.shell_env} session "
                        f"(not connected in local Windows PowerShell)."
                    )
                    continue

            cmd_matched = False
            for probe in probes:
                patterns = probe.get("match_any") or []
                if any(re.search(pat, live_cmd, re.IGNORECASE | re.DOTALL) for pat in patterns):
                    cmd_matched = True
                    pid = probe["id"]
                    if pid not in matched_ids:
                        matched_ids.append(pid)
                        out_parts.append(probe["output"])
                    clue = probe.get("clue")
                    if clue and clue not in self.discovered:
                        self.discovered.add(clue)
                        new_clues.append(clue)

            if not cmd_matched:
                out_parts.append(
                    self.world.get(
                        "default_miss_output",
                        "Command completed with no errors, but returned no anomalies relevant to the reported issue.",
                    )
                )

        return SimulationResult(
            output="Command output:\n" + "\n\n".join(out_parts),
            discovered_clues=new_clues,
            matched_probes=matched_ids,
            shell_mismatch=shell_mismatch,
        )
