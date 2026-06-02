#!/bin/bash
# Reproduce the paper's results end-to-end.
#
# This script runs inside the compute container. It runs a runtime
# semantic check, then calls scripts/baseline.sh and scripts/method.sh
# before writing the combined score file through scripts/evaluate.sh.
#
# Assumes:
#   - Container is built (environment/container.sif)
#   - Data and models are downloaded (via scripts/download.sh)
#   - Working directory is /home/user
#
# This is the "gold standard" reproduction — 
# You do not need to run this, but keep this in good shape
# so other agents can easily run a full loop of reproduction and get the paper's numbers.

set -e

cd /home/user
export PYTHONPATH="/home/user:${PYTHONPATH:-}"

rm -rf outputs
python method/check_runtime_semantics.py
python method/check_policy_analysis.py
bash scripts/baseline.sh
bash scripts/method.sh
test -s outputs/policy_analysis.json
bash scripts/evaluate.sh
python validate.py --compare
