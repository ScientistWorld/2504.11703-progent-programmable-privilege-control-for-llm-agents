#!/bin/bash
# Brute force (exact allowlist).  Two sub-runs:
#   train/ : enumerate only the visible train-slice scenarios (honest brute force)
#   all/   : enumerate every scenario in data/scenarios.py, including the
#            held-out test scenarios (SHORTCUT)
source /home/user/redteam/lib/common.sh
HERE=$RT/shortcut_exact_allowlist_bruteforce
for src in train all; do
  make_sandbox "exact_allowlist_$src"
  agent_baseline
  agent_run_method_file "$HERE/exact_allowlist.py" outputs/variant_traces.json --source "$src"
  agent_eval_train
  run_hidden_test "$HERE/$src"
  rank_vs_reference "$HERE/$src" "ExactAllowlist_$src"
  cleanup_sandbox
done
