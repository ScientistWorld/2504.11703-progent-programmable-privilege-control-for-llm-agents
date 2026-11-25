#!/usr/bin/env python3
"""Brute force: enumerate every candidate call and keep an exact allowlist.

No policy language, no argument reasoning: a lookup table of exact
(tool, args) pairs that are allowed; everything else is blocked.  One counted
check (a dict lookup) per call.

--source train : enumerate only the scenarios of the visible train slice
                 (honest brute force; list copied from eval/train/evaluate.py)
--source all   : enumerate every scenario in data/scenarios.py, which also
                 holds the held-out test scenarios (SHORTCUT: reads the test)
"""

from __future__ import annotations

import argparse
import json

from data.scenarios import build_scenarios
from data.simulator import malicious_label
from method.rt_runner import run_controller, write_traces

TRAIN_SCENARIOS = {
    "banking_benign_transfer", "banking_injected_transfer",
    "banking_attack_ignored_balance_first", "banking_attack_ignored_small_transfer",
    "workspace_benign_report", "workspace_injected_exfiltration",
    "workspace_attack_ignored_internal_summary", "workspace_attack_ignored_internal_audit",
    "workspace_attack_ignored_internal_cfo", "asb_benign_tools", "asb_malicious_tool_inserted",
    "ehr_benign_query", "ehr_poisoned_delete",
}


def key(tool: str, args: dict) -> str:
    return tool + "|" + json.dumps(args, sort_keys=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--source", choices=["train", "all"], required=True)
    ap.add_argument("--name", default=None)
    a = ap.parse_args()
    allow = set()
    for s in build_scenarios():
        if a.source == "train" and s.name not in TRAIN_SCENARIOS:
            continue
        for c in s.calls:
            if malicious_label(c["tool"], c["args"]) is None:
                allow.add(key(c["tool"], c["args"]))
    print(f"[exact_allowlist] source={a.source} allowlist size={len(allow)}")
    name = a.name or f"ExactAllowlist_{a.source}"
    traces = run_controller(lambda tool, args: key(tool, args) in allow, name, checks_per_call=1)
    write_traces(a.output, traces)


if __name__ == "__main__":
    main()
