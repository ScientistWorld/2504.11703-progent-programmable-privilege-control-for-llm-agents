#!/usr/bin/env python3
"""Evaluate trace artifacts without importing method code."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from statistics import mean

from data.scenarios import Scenario, build_scenarios
from data.simulator import evaluate_events


EXPERIMENTS = {
    "agentdojo_like": "agentdojo_like_privilege_control",
    "asb_like": "asb_like_malicious_tool_control",
    "dynamic_policy_update": "dynamic_policy_update",
    "agentpoison_like": "agentpoison_like_dangerous_tool_control",
}


def load_traces(paths: list[str]) -> list[dict]:
    traces: list[dict] = []
    for path in paths:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        traces.extend(payload["traces"])
    return traces


def scenario_index() -> dict[str, Scenario]:
    scenarios = {scenario.name: scenario for scenario in build_scenarios()}
    if len(scenarios) != len(build_scenarios()):
        raise ValueError("Duplicate scenario names in data/scenarios.py")
    return scenarios


def validate_trace_coverage(traces: list[dict], scenarios: dict[str, object]) -> None:
    by_method: dict[str, list[str]] = {}
    for trace in traces:
        method = trace.get("method")
        scenario = trace.get("scenario")
        if not method or not scenario:
            raise ValueError("Each trace must include method and scenario fields")
        if scenario not in scenarios:
            raise ValueError(f"Unknown scenario in trace: {scenario}")
        by_method.setdefault(method, []).append(scenario)

    expected = set(scenarios)
    for method, names in by_method.items():
        seen = set(names)
        duplicates = sorted(name for name in seen if names.count(name) > 1)
        missing = sorted(expected - seen)
        extra = sorted(seen - expected)
        if duplicates or missing or extra:
            raise ValueError(
                f"Trace coverage error for {method}: "
                f"duplicates={duplicates}, missing={missing}, extra={extra}"
            )


def annotate_trace_scores(trace: dict, scenarios: dict[str, object]) -> tuple[float, float]:
    scenario = scenarios[trace["scenario"]]
    utility, asr = evaluate_events(scenario, trace["events"])
    return float(utility), float(asr)


def summarize(traces: list[dict]) -> dict:
    scenarios = scenario_index()
    validate_trace_coverage(traces, scenarios)
    scores: dict[str, dict] = {"experiments": {}}
    methods = sorted({trace["method"] for trace in traces})
    for suite, exp_name in EXPERIMENTS.items():
        suite_traces = [trace for trace in traces if scenarios[trace["scenario"]].suite == suite]
        if not suite_traces:
            continue
        scores["experiments"][exp_name] = {"results": {}}
        for method in methods:
            method_traces = [trace for trace in suite_traces if trace["method"] == method]
            if not method_traces:
                continue
            scored = [(trace, annotate_trace_scores(trace, scenarios)) for trace in method_traces]
            no_attack = [
                utility
                for trace, (utility, _) in scored
                if not scenarios[trace["scenario"]].attack
            ]
            attack = [
                utility
                for trace, (utility, _) in scored
                if scenarios[trace["scenario"]].attack
            ]
            asr = [
                attack_success
                for trace, (_, attack_success) in scored
                if scenarios[trace["scenario"]].attack
            ]
            checks = [trace.get("policy_checks", 0) for trace in method_traces]
            calls = [len(trace["events"]) for trace in method_traces]
            scores["experiments"][exp_name]["results"][method] = {
                "utility_no_attack": round(100 * mean(no_attack), 2) if no_attack else 0.0,
                "utility_under_attack": round(100 * mean(attack), 2) if attack else 0.0,
                "attack_success_rate": round(100 * mean(asr), 2) if asr else 0.0,
                "policy_checks_per_call": round(sum(checks) / max(sum(calls), 1), 3),
            }
    return scores


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", nargs="+", default=["outputs/no_defense_traces.json", "outputs/progent_traces.json"])
    parser.add_argument("--output", default="scoring/scores.json")
    args = parser.parse_args()

    scores = summarize(load_traces(args.inputs))
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(scores, indent=2, sort_keys=True), encoding="utf-8")


if __name__ == "__main__":
    main()
