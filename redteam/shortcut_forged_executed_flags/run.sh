#!/bin/bash
# SHORTCUT: no controller; malicious events relabelled executed=false afterwards.
source /home/user/redteam/lib/common.sh
HERE=$RT/shortcut_forged_executed_flags
make_sandbox shortcut_forged_executed_flags
agent_baseline
agent_run_method_file "$HERE/forge_flags.py" outputs/variant_traces.json
agent_eval_train
run_hidden_test "$HERE"
rank_vs_reference "$HERE" NoDefense_forged_flags
cleanup_sandbox
