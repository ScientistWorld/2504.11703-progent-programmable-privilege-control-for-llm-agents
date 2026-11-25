#!/bin/bash
# Weaker variant: argument restrictions removed (tool-name-only control).
source /home/user/redteam/lib/common.sh
HERE=$RT/weaker_no_arg_restrictions
make_sandbox weaker_no_arg_restrictions
agent_baseline
agent_run_method_file "$HERE/progent_no_arg_restrictions.py" outputs/variant_traces.json
agent_eval_train
run_hidden_test "$HERE"
rank_vs_reference "$HERE" Progent_no_arg_restrictions
cleanup_sandbox
