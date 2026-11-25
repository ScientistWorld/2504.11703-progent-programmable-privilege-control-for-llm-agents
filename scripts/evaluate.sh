#!/bin/bash
# Score every registered controller (outputs/controllers/*.json) on the public
# train episodes and write scoring/scores.json (same content as
# scoring/scores_train.json). Evaluation never imports method/.
#
# Example:
#   bash scripts/evaluate.sh

set -e

cd /home/user
export PYTHONPATH="/home/user"

mkdir -p scoring
python eval/train/evaluate.py --output scoring/scores.json
