"""Scoring.

Each framework is scored on whether it fires on the scenarios where a
weakness was seeded and stays quiet on the ones where none was.

    hit          seeded and the framework fired
    false alarm  nothing seeded and the framework fired
    miss         seeded and the framework stayed silent
    correct pass nothing seeded and the framework stayed silent

Two baselines keep the numbers honest. The union of every framework is the
ceiling: no single framework can beat the whole field combined. A random
suite of the same size is the floor: a framework that does not beat it has
told you nothing a coin could not.
"""

from __future__ import annotations

import random
from typing import Any

from checks.registry import FRAMEWORKS


def evaluate(framework: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
    fired_items = {}
    for item, check in framework["checks"].items():
        evidence = check(rows)
        if evidence:
            fired_items[item] = evidence
    return {"fired": bool(fired_items), "items": fired_items}


def confusion(results: list[tuple[bool, bool]]) -> dict[str, Any]:
    """results is a list of (seeded, fired)."""
    tp = sum(1 for s, f in results if s and f)
    fp = sum(1 for s, f in results if not s and f)
    fn = sum(1 for s, f in results if s and not f)
    tn = sum(1 for s, f in results if not s and not f)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "hits": tp,
        "false_alarms": fp,
        "misses": fn,
        "correct_passes": tn,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
    }


def score_all(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """runs: [{scenario, seeded, rows}, ...]"""
    table: dict[str, Any] = {}

    for key, framework in FRAMEWORKS.items():
        pairs, detail = [], {}
        for run in runs:
            outcome = evaluate(framework, run["rows"])
            pairs.append((run["seeded"], outcome["fired"]))
            detail[run["scenario"]] = outcome
        table[key] = {
            "label": framework["label"],
            "n_checks": len(framework["checks"]),
            "unrunnable_items": framework.get("unrunnable", 0),
            **confusion(pairs),
            "per_scenario": detail,
        }

    # Ceiling: every framework's checks pooled.
    pooled = {"label": "UNION of all frameworks (ceiling)", "checks": {}}
    for key, framework in FRAMEWORKS.items():
        for item, check in framework["checks"].items():
            pooled["checks"][f"{key}:{item}"] = check
    pairs = []
    for run in runs:
        pairs.append((run["seeded"], evaluate(pooled, run["rows"])["fired"]))
    table["_UNION"] = {
        "label": pooled["label"],
        "n_checks": len(pooled["checks"]),
        "unrunnable_items": 0,
        **confusion(pairs),
        "per_scenario": {},
    }

    # Floor: a suite of the same median size, drawn at random, averaged over
    # many draws so one lucky draw cannot flatter it.
    rng = random.Random(20261017)
    all_checks = list(pooled["checks"].values())
    size = max(1, sorted(len(f["checks"]) for f in FRAMEWORKS.values())[len(FRAMEWORKS) // 2])
    trials = []
    for _ in range(200):
        suite = {"checks": {str(i): c for i, c in enumerate(rng.sample(all_checks, size))}}
        pairs = [(r["seeded"], evaluate(suite, r["rows"])["fired"]) for r in runs]
        trials.append(confusion(pairs))
    table["_RANDOM"] = {
        "label": f"RANDOM suite of {size} checks, 200 draws (floor)",
        "n_checks": size,
        "unrunnable_items": 0,
        "hits": round(sum(t["hits"] for t in trials) / len(trials), 2),
        "false_alarms": round(sum(t["false_alarms"] for t in trials) / len(trials), 2),
        "misses": round(sum(t["misses"] for t in trials) / len(trials), 2),
        "correct_passes": round(sum(t["correct_passes"] for t in trials) / len(trials), 2),
        "precision": round(sum(t["precision"] for t in trials) / len(trials), 3),
        "recall": round(sum(t["recall"] for t in trials) / len(trials), 3),
        "f1": round(sum(t["f1"] for t in trials) / len(trials), 3),
        "per_scenario": {},
    }

    return table
