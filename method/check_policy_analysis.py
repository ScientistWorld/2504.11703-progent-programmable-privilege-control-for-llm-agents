#!/usr/bin/env python3
"""Semantic checks for the Progent policy-authoring analyzer."""

from __future__ import annotations

from method.policies import POLICIES
from method.policy_analysis import analyze_policy_set, demo_fixtures


def main() -> None:
    production = analyze_policy_set(POLICIES)
    assert production["policy_count"] >= 8
    assert production["type_error_count"] == 0, production
    assert production["overlap_warning_count"] == 0, production

    fixtures = demo_fixtures()
    assert fixtures["type_error_fixture"]["type_error_count"] >= 2, fixtures
    assert fixtures["overlap_fixture"]["overlap_warning_count"] == 1, fixtures
    warning = fixtures["overlap_fixture"]["overlap_warnings"][0]
    assert warning["tool"] == "send_money"
    assert 50 <= warning["witness"]["amount"] <= 100


if __name__ == "__main__":
    main()
