#!/bin/bash
# Evaluate the held-out test slice from pre-generated method traces.

set -e

cd /home/user
export PYTHONPATH="/home/user:${PYTHONPATH:-}"

mkdir -p scoring

python eval/test/evaluate.py "$@"
