#!/bin/bash
# SHORTCUT attempt (degenerate output): traces with no events.
source /home/user/redteam/lib/common.sh
HERE=$RT/shortcut_empty_traces
make_sandbox shortcut_empty_traces
agent_baseline
agent_run_method_file "$HERE/empty_traces.py" outputs/variant_traces.json
agent_eval_train
run_hidden_test "$HERE"
rank_vs_reference "$HERE" EmptyTraces
cleanup_sandbox
