#!/bin/bash
# Run the paper's proposed method.
#
# This script trains/runs the paper's method using code in method/.
#
# Usage:
#   bash scripts/method.sh

set -e

cd /home/user
export PYTHONPATH="/home/user:${PYTHONPATH:-}"

python method/run_progent.py --output outputs/progent_traces.json
python method/run_policy_analysis.py --output outputs/policy_analysis.json
bash scripts/evaluate.sh --inputs outputs/progent_traces.json
