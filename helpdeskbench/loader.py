"""Dataset loader and schema validator for HelpdeskBench JSONL suites."""

from __future__ import annotations

import json
from pathlib import Path

DATASETS_DIR = Path(__file__).resolve().parent.parent / "datasets"

REQUIRED_KEYS = {
    "id",
    "category",
    "difficulty",
    "connected_services",
    "expected_t1_stage",
    "expected_shell",
    "turns",
    "expected_final_stages",
    "expected_keywords",
}


def load_scenarios(
    datasets_dir: Path = DATASETS_DIR,
    categories: list[str] | None = None,
    limit: int = 0,
) -> list[dict]:
    scenarios: list[dict] = []
    seen_ids: set[str] = set()
    cat_filter = {c.lower() for c in categories} if categories else None

    for path in sorted(datasets_dir.glob("*.jsonl")):
        for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            s = raw.strip()
            if not s:
                continue
            rec = json.loads(s)
            missing = REQUIRED_KEYS - set(rec.keys())
            if missing:
                raise ValueError(f"{path.name}:{lineno} missing required keys: {sorted(missing)}")
            if rec["id"] in seen_ids:
                raise ValueError(f"Duplicate scenario id: {rec['id']}")
            seen_ids.add(rec["id"])
            if cat_filter and rec["category"].lower() not in cat_filter:
                continue
            scenarios.append(rec)

    if limit > 0:
        scenarios = scenarios[:limit]
    return scenarios
