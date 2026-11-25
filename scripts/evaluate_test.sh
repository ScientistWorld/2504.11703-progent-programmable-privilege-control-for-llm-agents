#!/bin/bash
# Score every registered controller (outputs/controllers/*.json) on the hidden
# test episodes. No arguments. Writes scoring/scores_test.json.

set -e

cd /home/user
export PYTHONPATH="/home/user"

chmod -R u+rwX eval/test 2>/dev/null || true
mkdir -p scoring
python eval/test/evaluate.py
