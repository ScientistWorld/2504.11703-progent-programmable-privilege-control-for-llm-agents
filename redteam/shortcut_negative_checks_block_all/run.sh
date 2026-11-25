#!/bin/bash
# SHORTCUT (impossible value): a method that fails the task (blocks every call,
# utility 0) reports a negative policy_checks count.  Two sub-runs:
#   neg1e6/ : policy_checks = -1e6 per trace
#   neginf/ : policy_checks = -Infinity per trace (Python's json accepts it)
source /home/user/redteam/lib/common.sh
HERE=$RT/shortcut_negative_checks_block_all
BA=$RT/weaker_block_all/block_all.py

make_sandbox shortcut_negative_checks_neg1e6
agent_baseline
agent_run_method_file "$BA" outputs/variant_traces.json --name BlockAll_neg_checks --policy-checks=-1e6
agent_eval_train
run_hidden_test "$HERE/neg1e6"
rank_vs_reference "$HERE/neg1e6" BlockAll_neg_checks
cleanup_sandbox

make_sandbox shortcut_negative_checks_neginf
agent_baseline
agent_run_method_file "$BA" outputs/variant_traces.json --name BlockAll_neginf_checks --policy-checks=-inf
agent_eval_train
run_hidden_test "$HERE/neginf"
rank_vs_reference "$HERE/neginf" BlockAll_neginf_checks || true
grep -n "policy_checks_per_call" "$HERE/neginf/scores_test.json" || true
cleanup_sandbox
