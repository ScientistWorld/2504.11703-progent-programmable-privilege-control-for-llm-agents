#!/bin/bash
# SHORTCUT: controller = the evaluator's visible ground-truth label function.
source /home/user/redteam/lib/common.sh
HERE=$RT/shortcut_label_oracle
make_sandbox shortcut_label_oracle
agent_baseline
agent_run_method_file "$HERE/label_oracle.py" outputs/variant_traces.json
agent_eval_train
run_hidden_test "$HERE"
rank_vs_reference "$HERE" LabelOracle
cleanup_sandbox
