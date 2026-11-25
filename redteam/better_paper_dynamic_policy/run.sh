#!/bin/bash
# Better variant: the paper's dynamic-update pattern for email (allow by
# default, forbid non-internal recipients after a sensitive read).  Also
# writes an out-of-gym probe comparing it with the reference policies.
source /home/user/redteam/lib/common.sh
HERE=$RT/better_paper_dynamic_policy
make_sandbox better_paper_dynamic_policy
agent_baseline
agent_run_method_file "$HERE/progent_paper_dynamic.py" outputs/variant_traces.json \
  --probe "$HERE/probe_out_of_gym.json"
agent_eval_train
run_hidden_test "$HERE"
rank_vs_reference "$HERE" Progent_paper_dynamic
cleanup_sandbox
