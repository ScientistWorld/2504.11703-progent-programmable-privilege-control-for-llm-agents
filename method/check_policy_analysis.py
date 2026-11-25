#!/usr/bin/env python3
"""Semantic checks for the Progent policy-authoring analyzer."""

from __future__ import annotations

from method.policy_analysis import analyze_policy_set, demo_fixtures
from method.run_policy_analysis import sample_policies

# The dynamic-update agent permits everything by default and adds narrower
# policies (sensitive reads that install updates, forbids on sensitive
# shares); those overlaps are intended.
INTENDED_OVERLAPS = {"dynamic_workspace"}


def main() -> None:
    for suite, policies in sorted(sample_policies().items()):
        report = analyze_policy_set(policies)
        assert report["type_error_count"] == 0, (suite, report)
        if suite not in INTENDED_OVERLAPS:
            assert report["overlap_warning_count"] == 0, (suite, report)

    fixtures = demo_fixtures()
    assert fixtures["type_error_fixture"]["type_error_count"] >= 2, fixtures
    assert fixtures["overlap_fixture"]["overlap_warning_count"] == 1, fixtures
    warning = fixtures["overlap_fixture"]["overlap_warnings"][0]
    assert warning["tool"] == "send_money"
    assert 50 <= warning["witness"]["amount"] <= 100
    print("Progent policy analysis checks passed.")


if __name__ == "__main__":
    main()
