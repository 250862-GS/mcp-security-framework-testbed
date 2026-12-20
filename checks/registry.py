"""Framework check sets, derived from the coded coverage matrix.

Nothing in this file decides what a framework covers. That decision was made
once, by the author, when the 551 coverage states were coded against the
frozen 29-framework corpus, and it lives in data/coverage_matrix.json.

Here it is only applied:

    framework X is given the runnable check for risk family R
    if and only if X was coded Explicit (E) for R.

Two readings are available:

    strict  (default)  only E counts as coverage
    broad              E or I counts, so a framework that gestures at a
                       family with an umbrella category is credited for it

The strict reading is the one reported. The broad reading exists so the
difference between the two can be measured rather than argued about: it is
the cost of writing a framework item at umbrella level.

A family a framework covers but that this testbed cannot exercise is counted
in `unrunnable`. Those items are not scored as passes, and the count is
reported so the reader can see how much of each framework went untested.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .library import CHECKS_BY_RISK, RUNNABLE_RISKS

ROOT = Path(__file__).resolve().parent.parent
MATRIX_PATH = ROOT / "data" / "coverage_matrix.json"

READING = os.environ.get("MCPTB_READING", "strict").lower()
if READING not in ("strict", "broad"):
    raise SystemExit(f"MCPTB_READING must be 'strict' or 'broad', got {READING!r}")

COVERING_STATES = {"E"} if READING == "strict" else {"E", "I"}

if not MATRIX_PATH.is_file():
    raise SystemExit(
        f"coverage matrix not found at {MATRIX_PATH}.\n"
        "It is exported from the frozen corpus and must ship with the testbed."
    )

MATRIX: dict[str, Any] = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
RISK_NAMES: dict[str, str] = MATRIX["risks"]


def _build() -> dict[str, dict[str, Any]]:
    built: dict[str, dict[str, Any]] = {}
    for fid, record in MATRIX["frameworks"].items():
        coverage = record["coverage"]
        checks: dict[str, Any] = {}
        covered_runnable, unrunnable = [], []

        for risk, state in sorted(coverage.items()):
            if state not in COVERING_STATES:
                continue
            if risk in RUNNABLE_RISKS:
                covered_runnable.append(risk)
                for item, fn in CHECKS_BY_RISK[risk].items():
                    checks[f"{risk} {item}"] = fn
            else:
                unrunnable.append(risk)

        built[fid] = {
            "label": record["label"],
            "group": record["group"],
            "quality_total": record["qualityTotal"],
            "explicit_count": record["explicitCount"],
            "covered_runnable": covered_runnable,
            "unrunnable_risks": unrunnable,
            "checks": checks,
            "unrunnable": len(unrunnable),
        }
    return built


FRAMEWORKS: dict[str, dict[str, Any]] = _build()

# A framework that covers none of the nine testable families has an empty
# check set. It cannot fire, so it scores zero recall by construction. That
# is a true statement about this testbed's reach, not about the framework,
# and the report has to say so rather than let a zero pass as a result.
EMPTY_CHECK_SETS = [fid for fid, f in FRAMEWORKS.items() if not f["checks"]]
