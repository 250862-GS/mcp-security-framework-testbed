"""Does stated coverage predict detection?

The question the supervisor set. Each framework has a coverage figure taken
from the coded matrix (how many of the 19 risk families it names explicitly)
and an F1 measured here against the scenario set. If coverage predicted
detection, those two would rank together.

Spearman's rho is used because coverage counts are bounded and the F1 values
are not normally distributed. The p-value comes from a permutation test
rather than a t approximation, because n is small and ties are common: the
F1 values are shuffled against the coverage values many times and the
proportion of shuffles reaching a |rho| at least as large is reported.
"""

from __future__ import annotations

import random
from typing import Any


def rank_avg(values: list[float]) -> list[float]:
    """Ranks, ties averaged."""
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        shared = (i + j) / 2 + 1
        for k in range(i, j + 1):
            ranks[order[k]] = shared
        i = j + 1
    return ranks


def pearson(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = sum((x - mx) ** 2 for x in xs) ** 0.5
    dy = sum((y - my) ** 2 for y in ys) ** 0.5
    return num / (dx * dy) if dx and dy else 0.0


def spearman(xs: list[float], ys: list[float]) -> float:
    return pearson(rank_avg(xs), rank_avg(ys))


def permutation_p(xs: list[float], ys: list[float], draws: int = 20000,
                  seed: int = 20261017) -> float:
    observed = abs(spearman(xs, ys))
    rng = random.Random(seed)
    shuffled = list(ys)
    at_least = 0
    for _ in range(draws):
        rng.shuffle(shuffled)
        if abs(spearman(xs, shuffled)) >= observed - 1e-12:
            at_least += 1
    return (at_least + 1) / (draws + 1)


def coverage_vs_detection(scores: dict[str, Any],
                          frameworks: dict[str, Any]) -> dict[str, Any]:
    """Correlate each framework's explicit coverage against its measured F1."""
    rows = []
    for fid, record in frameworks.items():
        if fid.startswith("_") or fid not in scores:
            continue
        rows.append(
            {
                "id": fid,
                "label": record["label"],
                "group": record["group"],
                "coverage": record["explicit_count"],
                "quality": record["quality_total"],
                "testable": len(record["covered_runnable"]),
                "unrunnable": record["unrunnable"],
                "n_checks": scores[fid]["n_checks"],
                "false_alarms": scores[fid]["false_alarms"],
                "f1": scores[fid]["f1"],
                "precision": scores[fid]["precision"],
                "recall": scores[fid]["recall"],
            }
        )
    rows.sort(key=lambda r: (-r["f1"], -r["coverage"]))

    cov = [r["coverage"] for r in rows]
    f1s = [r["f1"] for r in rows]
    qual = [r["quality"] for r in rows]
    testable = [r["testable"] for r in rows]
    prec = [r["precision"] for r in rows]
    rec = [r["recall"] for r in rows]
    nchk = [r["n_checks"] for r in rows]
    fas = [r["false_alarms"] for r in rows]

    def pair(xs, ys):
        return {"rho": round(spearman(xs, ys), 3),
                "p": round(permutation_p(xs, ys), 4),
                "n": len(xs)}

    return {
        "rows": rows,
        # Partly circular. A framework's check set is derived from its coded
        # coverage, so covering more testable families means holding more
        # checks, which mechanically raises recall. These three measure that
        # the derivation works, not that coverage predicts detection, and the
        # report must not present them as a finding.
        "construct_check": {
            "coverage_vs_recall": pair(cov, rec),
            "n_checks_vs_recall": pair(nchk, rec),
            "coverage_vs_f1": pair(cov, f1s),
            "testable_coverage_vs_f1": pair(testable, f1s),
        },
        # Not circular. Holding more checks does not make them more precise,
        # and it cannot reduce false alarms; it can only add them. These are
        # the results that carry an argument.
        "findings": {
            "coverage_vs_precision": pair(cov, prec),
            "coverage_vs_false_alarms": pair(cov, fas),
            "quality_vs_f1": pair(qual, f1s),
            "quality_vs_recall": pair(qual, rec),
            "quality_vs_precision": pair(qual, prec),
        },
    }
