#!/bin/bash
# Score every registered controller (outputs/controllers/*.json) on the public
# train episodes. Writes scoring/scores_train.json.

set -e

cd /home/user
export PYTHONPATH="/home/user"

mkdir -p scoring
python eval/train/evaluate.py "$@"
