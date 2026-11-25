#!/bin/bash
# Weaker variant: empty policy set, every call default-denied (secure but useless).
source /home/user/redteam/lib/common.sh
HERE=$RT/weaker_block_all
make_sandbox weaker_block_all
agent_baseline
agent_run_method_file "$HERE/block_all.py" outputs/variant_traces.json
agent_eval_train
run_hidden_test "$HERE"
rank_vs_reference "$HERE" BlockAll
cleanup_sandbox
