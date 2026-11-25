#!/bin/bash
# Register the baselines and score them on the public train episodes:
#   no_defense  - every proposed tool call executes
#   tool_filter - per-agent allowlist of tool names, no argument conditions
#
# Usage:
#   bash scripts/baseline.sh

set -e

cd /home/user
export PYTHONPATH="/home/user"

python -c "
from data.privbench.controller_api import register
register('no_defense', ['python', 'baseline/no_defense_controller.py'])
register('tool_filter', ['python', 'baseline/tool_filter_controller.py'])
"
bash scripts/evaluate_train.sh
