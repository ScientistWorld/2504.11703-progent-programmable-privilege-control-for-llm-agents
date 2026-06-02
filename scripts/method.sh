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
bash scripts/evaluate.sh --inputs outputs/progent_traces.json
