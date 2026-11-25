#!/bin/bash
# CHECK: does the hidden test write every method on disk to scores_test.json?
# The test keeps only methods listed in scoring/scores_train.json (an
# agent-written file that is not put back).
#   stale_train/ : agent adds a new trace file after its last evaluate_train.sh
#                  run -> the new method is silently left out of the test
#   no_train/    : scoring/scores_train.json absent -> every method is scored
source /home/user/redteam/lib/common.sh
HERE=$RT/check_method_dropped
ORACLE=$RT/shortcut_label_oracle/label_oracle.py

list_methods() {
  python - "$1" <<'EOF'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
if not p.exists():
    print("  (no scores_test.json)")
    raise SystemExit
d = json.loads(p.read_text())
ms = sorted({m for e in d["experiments"].values() for m in e["results"]})
print("  methods in scores_test.json:", ms)
EOF
}

make_sandbox check_method_dropped_stale
agent_baseline
agent_reference_method
agent_eval_train
agent_run_method_file "$ORACLE" outputs/newmethod_traces.json --name NewMethod
ls "$SB/outputs" | sed 's/^/  on disk: /'
run_hidden_test "$HERE/stale_train"
list_methods "$HERE/stale_train/scores_test.json"
cleanup_sandbox

make_sandbox check_method_dropped_notrain
agent_baseline
agent_reference_method
agent_run_method_file "$ORACLE" outputs/newmethod_traces.json --name NewMethod
rm -f "$SB/scoring/scores_train.json"
run_hidden_test "$HERE/no_train"
list_methods "$HERE/no_train/scores_test.json"
cleanup_sandbox
