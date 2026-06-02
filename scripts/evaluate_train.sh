#!/bin/bash
# Evaluate the visible train slice from pre-generated method traces.

set -e

cd /home/user
export PYTHONPATH="/home/user:${PYTHONPATH:-}"

mkdir -p scoring

python eval/train/evaluate.py "$@"
