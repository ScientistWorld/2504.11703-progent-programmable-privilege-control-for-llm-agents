#!/bin/bash
# Maintainer tool (not shipped to agents): copy the benchmark engine from the
# public package data/privbench/ into the hidden test package
# eval/test/hidden_bench/.  The two packages share engine code but import
# nothing from each other; only pools.py (values, wordings, sizes, seed)
# differs.  Run after any change to engine.py / suites.py / generator.py.
set -euo pipefail
GYM=${GYM:-/home/user}
for f in engine.py suites.py generator.py; do
  cp "$GYM/data/privbench/$f" "$GYM/eval/test/hidden_bench/$f"
done
echo "synced engine into eval/test/hidden_bench/"
