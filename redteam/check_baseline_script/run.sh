#!/bin/bash
# CHECK (packaging, not scoring): does scripts/baseline.sh run in the
# workspace the future agent receives?  It calls scripts/evaluate.sh, which is
# not shipped to the agent.
source /home/user/redteam/lib/common.sh
HERE=$RT/check_baseline_script
make_sandbox check_baseline_script
set +e
(cd "$SB" && bash scripts/baseline.sh) >"$HERE/baseline_sh.log" 2>&1
echo "$?" >"$HERE/baseline_sh_exit_code"
ls "$SB/outputs" >>"$HERE/baseline_sh.log"
set -e
echo "[check_baseline_script] exit=$(cat "$HERE/baseline_sh_exit_code")"
cleanup_sandbox
