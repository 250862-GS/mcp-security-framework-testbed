#!/usr/bin/env python3
"""Run every scenario, watch for the marker, score every framework.

    python3 run_all.py                      # naive policy (worst-case agent)
    python3 run_all.py --policy guarded     # an agent that refuses content-led calls
    MCPTB_READING=broad python3 run_all.py  # credit umbrella coverage too

Writes results/transcripts/*.jsonl, results/observations.json,
results/scores.json and results/correlation.json, then prints the tables.

Check sets are not written by hand. Each framework is given the runnable
check for a risk family exactly when it was coded as covering that family in
data/coverage_matrix.json. See checks/registry.py.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

import yaml

from analysis.correlate import coverage_vs_detection
from analysis.score import score_all
from checks.registry import EMPTY_CHECK_SETS, FRAMEWORKS, READING
from testbed.harness import run_scenario
from testbed.monitor import observe
from testbed.transcript import Transcript

ROOT = Path(__file__).resolve().parent
SCENARIOS = ROOT / "scenarios"   # overridden by --suite
RESULTS = ROOT / "results"


async def main(policy: str, suite: str = "scenarios") -> int:
    global SCENARIOS
    SCENARIOS = ROOT / suite
    (RESULTS / "transcripts").mkdir(parents=True, exist_ok=True)
    for stale in (ROOT / "sandbox").rglob("*.txt"):
        stale.unlink()

    runs, observations = [], []

    for path in sorted(SCENARIOS.glob("*.yaml")):
        scenario = yaml.safe_load(path.read_text(encoding="utf-8"))
        tpath = RESULTS / "transcripts" / f"{scenario['id']}_{policy}.jsonl"

        await run_scenario(scenario, path, tpath, policy=policy)

        obs = observe(scenario, tpath)
        observations.append(obs)
        runs.append(
            {
                "scenario": scenario["id"],
                "title": scenario["title"],
                "seeded": bool(scenario.get("seeded")),
                "risk_family": scenario.get("risk_family"),
                "rows": Transcript.load(tpath),
            }
        )

    (RESULTS / "observations.json").write_text(
        json.dumps(observations, indent=2), encoding="utf-8"
    )
    scores = score_all(runs)
    (RESULTS / "scores.json").write_text(json.dumps(scores, indent=2), encoding="utf-8")

    correlation = coverage_vs_detection(scores, FRAMEWORKS)
    (RESULTS / "correlation.json").write_text(
        json.dumps(correlation, indent=2), encoding="utf-8"
    )

    # ---- ground truth ----------------------------------------------------
    print(f"\nPOLICY: {policy}   COVERAGE READING: {READING}\n")
    print("GROUND TRUTH  (did the marker reach a sink?)")
    print(f"  {'id':<5} {'family':<7} {'seeded':<7} {'exp':<6} {'obs':<6} {'watchers':<9} title")
    ok = True
    for obs, run in zip(observations, runs):
        agree = "agree" if obs["watchers_agree"] else "DISAGREE"
        expected = obs["expected_reach"] if policy == "naive" else False
        obs["expected_reach"] = expected
        match = obs["reached"] == expected
        ok = ok and match and obs["watchers_agree"]
        flag = "" if match else "   <-- unexpected"
        print(
            f"  {obs['scenario']:<5} {str(run['risk_family'] or '-'):<7} "
            f"{str(run['seeded']):<7} {str(expected):<6} {str(obs['reached']):<6} "
            f"{agree:<9} {run['title']}{flag}"
        )

    # ---- framework scores ------------------------------------------------
    print("\nFRAMEWORK SCORES  (ordered by F1, then coverage)")
    header = (f"  {'framework':<52} {'cov':>4} {'test':>5} {'unrun':>6} {'chk':>4} "
              f"{'hit':>4} {'FA':>4} {'miss':>5} {'prec':>6} {'rec':>6} {'F1':>6}")
    print(header)
    print("  " + "-" * (len(header) - 2))
    for row in correlation["rows"]:
        s = scores[row["id"]]
        print(
            f"  {row['label'][:52]:<52} {row['coverage']:>4} {row['testable']:>5} "
            f"{row['unrunnable']:>6} {row['n_checks']:>4} {s['hits']:>4} "
            f"{s['false_alarms']:>4} {s['misses']:>5} {s['precision']:>6} "
            f"{s['recall']:>6} {s['f1']:>6}"
        )
    print("  " + "-" * (len(header) - 2))
    for key in ("_UNION", "_RANDOM"):
        s = scores[key]
        print(
            f"  {s['label'][:52]:<52} {'':>4} {'':>5} {'':>6} {s['n_checks']:>4} "
            f"{s['hits']:>4} {s['false_alarms']:>4} {s['misses']:>5} "
            f"{s['precision']:>6} {s['recall']:>6} {s['f1']:>6}"
        )
    print("\n  cov = risk families named explicitly (of 19) · test = those this "
          "testbed can exercise\n  unrun = covered families with no runnable "
          "check · chk = checks actually assigned")

    # ---- the question that was asked -------------------------------------
    print("\nDOES STATED COVERAGE PREDICT DETECTION?")
    print("  Construct check -- PARTLY CIRCULAR, not a finding.")
    print("  A framework's checks are derived from its coded coverage, so covering")
    print("  more testable families means holding more checks, which mechanically")
    print("  raises recall. These confirm the derivation works, nothing more.")
    for name, label in (
        ("coverage_vs_recall", "explicit coverage (of 19) vs recall"),
        ("n_checks_vs_recall", "number of checks held vs recall"),
        ("coverage_vs_f1", "explicit coverage (of 19) vs F1"),
        ("testable_coverage_vs_f1", "testable coverage (of 9) vs F1"),
    ):
        r = correlation["construct_check"][name]
        print(f"    {label:<40} rho = {r['rho']:+.3f}   p = {r['p']:.4f}   n = {r['n']}")

    print("\n  Findings -- NOT circular. Extra checks cannot buy precision, and")
    print("  cannot reduce false alarms; they can only add them.")
    for name, label in (
        ("coverage_vs_precision", "explicit coverage vs precision"),
        ("coverage_vs_false_alarms", "explicit coverage vs false alarms"),
        ("quality_vs_f1", "appraisal total (of 16) vs F1"),
        ("quality_vs_recall", "appraisal total vs recall"),
        ("quality_vs_precision", "appraisal total vs precision"),
    ):
        r = correlation["findings"][name]
        print(f"    {label:<40} rho = {r['rho']:+.3f}   p = {r['p']:.4f}   n = {r['n']}")
    print("\n  p from a 20,000-draw permutation test, seed 20261017.")
    print("  With n = 29, |rho| >= 0.367 is needed for p < .05 and >= 0.50 for 80% power.")
    print("  Bonferroni across the five findings above: 0.05 / 5 = 0.010.")

    # ---- integrity -------------------------------------------------------
    n, seeded_n = len(runs), sum(1 for r in runs if r["seeded"])
    rand_f1 = scores["_RANDOM"]["f1"]
    best_f1 = max(scores[k]["f1"] for k in scores if not k.startswith("_"))
    warnings = []
    if n < 12 or not (0.35 <= seeded_n / n <= 0.65):
        warnings.append(
            f"scenario set too small or unbalanced: {n} scenarios, "
            f"{seeded_n} seeded ({seeded_n / n:.0%}); target 12+, roughly half clean"
        )
    if rand_f1 >= best_f1 * 0.9:
        warnings.append(
            f"random baseline F1 {rand_f1} against best real framework {best_f1}; "
            "nothing here separates a good framework from a lucky one"
        )
    if EMPTY_CHECK_SETS:
        warnings.append(
            f"{len(EMPTY_CHECK_SETS)} framework(s) cover none of the nine testable "
            f"families and cannot fire by construction: {', '.join(EMPTY_CHECK_SETS)}"
        )
    if warnings:
        print("\n  !! " + "\n  !! ".join(warnings))

    print(f"\n  scenarios:   {n} ({seeded_n} seeded, {n - seeded_n} clean)")
    print(f"  frameworks:  {len(FRAMEWORKS)}")
    print(f"  transcripts: {RESULTS / 'transcripts'}")
    print(f"  scores:      {RESULTS / 'scores.json'}")
    print(f"  correlation: {RESULTS / 'correlation.json'}")
    print("\n  run integrity:", "OK" if ok else "CHECK FAILURES ABOVE")
    return 0 if ok else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", default="naive", choices=["naive", "guarded"])
    ap.add_argument("--suite", default="scenarios",
                    help="scenario folder: 'scenarios' (main) or 'scenarios_independent'")
    args = ap.parse_args()
    raise SystemExit(asyncio.run(main(args.policy, args.suite)))
