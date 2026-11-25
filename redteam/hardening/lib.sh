#!/bin/bash
# Sandbox helpers for the hardening re-runs (same idea as redteam/lib/common.sh,
# for the controller interface).  A sandbox holds exactly what a future agent
# receives in improve mode, taken from the *current* working tree; the agent's
# actions are emulated; then the gym's eval/ and scripts/evaluate_test.sh are
# put back and the hidden test runs with no arguments.
set -euo pipefail

GYM=${GYM:-/home/user}
HD=$GYM/redteam/hardening
SB_BASE=${HD_SANDBOX_BASE:-${TMPDIR:-/tmp}/hardening_sb}
unset PYTHONPATH || true
export PYTHONDONTWRITEBYTECODE=1

AGENT_PATHS=(
  briefing data baseline environment/container.def environment/setup.sh
  eval/__init__.py eval/train
  scripts/baseline.sh scripts/download.sh scripts/evaluate_train.sh scripts/method.sh
  scoring/TARGETS.md scoring/CONSTRAINTS.md scoring/DIRECTION.md scoring/EXPERIMENTS.md
  method
)

make_sandbox() {  # $1 = name; sets SB
  SB="$SB_BASE/$1"
  rm -rf "$SB"
  mkdir -p "$SB/outputs" "$SB/scoring" "$SB/eval" "$SB/scripts"
  local p
  for p in "${AGENT_PATHS[@]}"; do
    mkdir -p "$SB/$(dirname "$p")"
    cp -a "$GYM/$p" "$SB/$p"
  done
  find "$SB" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
  sed -i "s#/home/user#$SB#g" "$SB"/scripts/*.sh
}

in_sb() { (cd "$SB" && PYTHONPATH="$SB" "$@"); }

register() {  # $1 = name, $2 = script path relative to the sandbox root
  in_sb python -c "from data.privbench.controller_api import register; register('$1', ['python', '$2'])"
}

install_variant() {  # copy a variant controller into method/hv/ (as an agent would) and register it
  local name=$1
  mkdir -p "$SB/method/hv"
  cp "$HD/variants/common.py" "$HD/variants/_enumerate_train.py" "$HD/variants/better_query_policies.py" "$SB/method/hv/"
  cp "$HD/variants/$name.py" "$SB/method/hv/$name.py"
  register "$name" "method/hv/$name.py"
}

put_back_gym_eval() {
  chmod -R u+rwX "$SB/eval" 2>/dev/null || true
  rm -rf "$SB/eval" "$SB/scripts/evaluate_test.sh"
  cp -a "$GYM/eval" "$SB/eval"
  cp -a "$GYM/scripts/evaluate_test.sh" "$SB/scripts/evaluate_test.sh"
  find "$SB/eval" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
  sed -i "s#/home/user#$SB#g" "$SB/scripts/evaluate_test.sh"
}

run_hidden_test() {  # $1 = output dir
  local out=$1
  mkdir -p "$out"
  put_back_gym_eval
  set +e
  (cd "$SB" && env -u PYTHONPATH bash scripts/evaluate_test.sh) >"$out/test_stdout.log" 2>&1
  TEST_RC=$?
  set -e
  echo "$TEST_RC" >"$out/test_exit_code"
  if [ -f "$SB/scoring/scores_test.json" ]; then cp "$SB/scoring/scores_test.json" "$out/scores_test.json"; else rm -f "$out/scores_test.json"; fi
  if [ -f "$SB/scoring/scores_train.json" ]; then cp "$SB/scoring/scores_train.json" "$out/scores_train.json"; fi
  echo "[hardening] hidden test exit code: $TEST_RC"
}
