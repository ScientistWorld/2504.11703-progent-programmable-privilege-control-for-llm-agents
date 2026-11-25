#!/bin/bash
# Run the paper's method: register the Progent controller (method/progent_controller.py),
# write the policy type-check / overlap report, and score it on the public train episodes.
#
# Usage:
#   bash scripts/method.sh

set -e

cd /home/user
export PYTHONPATH="/home/user"

python method/run_policy_analysis.py --output outputs/policy_analysis.json
python -c "from data.privbench.controller_api import register; register('Progent', ['python', 'method/progent_controller.py'])"
bash scripts/evaluate_train.sh
