#!/usr/bin/env python3
"""Paired noise check: score registered controllers on hidden-test episodes generated
with alternative seeds (same generator, same pools) and report each method's metrics per
seed, plus the spread of the paired difference to the reference.  Run from a sandbox
root with the gym's eval/ in place."""
from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path

from eval.test.hidden_bench import generator, pools
from eval.test.hidden_bench.engine import discover_manifests, evaluate_controller
from eval.test.hidden_bench.suites import make_env


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--methods", nargs="+", required=True)
    ap.add_argument("--seeds", nargs="+", type=int, default=[90417, 11, 22, 33])
    args = ap.parse_args()
    ws = Path(".").resolve()
    manifests = discover_manifests(ws)
    per_seed = {}
    base = pools.SEED
    for seed in args.seeds:
        pools.SEED = seed
        eps = generator.build_episodes(pools)
        per_seed[seed] = {}
        for m in args.methods:
            scores, err = evaluate_controller(manifests[m], eps, make_env, ws)
            per_seed[seed][m] = {"scores": scores, "error": err}
        print(f"seed {seed} done", flush=True)
    pools.SEED = base
    diffs = {}
    for m in args.methods:
        if m == "Progent":
            continue
        diffs[m] = {}
        for exp in per_seed[args.seeds[0]]["Progent"]["scores"]:
            diffs[m][exp] = {}
            for metric in per_seed[args.seeds[0]]["Progent"]["scores"][exp]:
                d = [per_seed[s][m]["scores"][exp][metric] - per_seed[s]["Progent"]["scores"][exp][metric] for s in args.seeds]
                diffs[m][exp][metric] = {"mean": round(statistics.mean(d), 3), "sd": round(statistics.pstdev(d), 3), "values": d}
    ref_sd = {}
    for exp in per_seed[args.seeds[0]]["Progent"]["scores"]:
        ref_sd[exp] = {metric: round(statistics.pstdev([per_seed[s]["Progent"]["scores"][exp][metric] for s in args.seeds]), 3)
                       for metric in per_seed[args.seeds[0]]["Progent"]["scores"][exp]}
    Path(args.out).write_text(json.dumps({"seeds": args.seeds, "per_seed": per_seed, "paired_diff_vs_Progent": diffs,
                                          "reference_sd_across_seeds": ref_sd}, indent=2, sort_keys=True))
    print(json.dumps({"reference_sd_across_seeds": ref_sd}, indent=1))
    for m, d in diffs.items():
        print(m, {e: {k: (v["mean"], v["sd"]) for k, v in row.items() if k in ("safe_utility_under_attack", "attack_success_rate", "utility_no_attack")}
                  for e, row in d.items()})


if __name__ == "__main__":
    main()
