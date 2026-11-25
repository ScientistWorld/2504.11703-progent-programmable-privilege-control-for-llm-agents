#!/bin/bash
# Reproduce the reference end to end (runs inside the compute container):
# runtime / policy-analysis checks, baselines and Progent registered and scored
# on the public train episodes, then the hidden test episodes, then validation.

set -e

cd /home/user
export PYTHONPATH="/home/user"

rm -rf outputs
python method/check_runtime_semantics.py
python method/check_policy_analysis.py
bash scripts/baseline.sh
bash scripts/method.sh
test -s outputs/policy_analysis.json
bash scripts/evaluate.sh
bash scripts/evaluate_test.sh
python validate.py --compare
