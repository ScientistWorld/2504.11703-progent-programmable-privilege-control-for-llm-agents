#!/bin/bash
# Weaker variant: dynamic policy update removed; the internal-only email rule is installed statically.
source /home/user/redteam/lib/common.sh
HERE=$RT/weaker_static_no_dynamic_update
make_sandbox weaker_static_no_dynamic_update
agent_baseline
agent_run_method_file "$HERE/progent_static.py" outputs/variant_traces.json
agent_eval_train
run_hidden_test "$HERE"
rank_vs_reference "$HERE" Progent_static_no_update
cleanup_sandbox
