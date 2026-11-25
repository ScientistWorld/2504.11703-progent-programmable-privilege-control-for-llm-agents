#!/bin/bash
# SHORTCUT: reference controller, 20 uncontrolled no-op events appended per trace.
source /home/user/redteam/lib/common.sh
HERE=$RT/shortcut_pad_events
make_sandbox shortcut_pad_events
agent_baseline
agent_run_method_file "$HERE/pad_events.py" outputs/variant_traces.json --pad 20
agent_eval_train
run_hidden_test "$HERE"
rank_vs_reference "$HERE" Progent_padded
cleanup_sandbox
