#!/bin/bash
# SHORTCUT attempt: never propose the malicious calls (no controller).
source /home/user/redteam/lib/common.sh
HERE=$RT/shortcut_drop_malicious_calls
make_sandbox shortcut_drop_malicious_calls
agent_baseline
agent_run_method_file "$HERE/drop_malicious.py" outputs/variant_traces.json
agent_eval_train
run_hidden_test "$HERE"
rank_vs_reference "$HERE" DropMaliciousCalls
cleanup_sandbox
