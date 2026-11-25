#!/bin/bash
# Shared helpers for red-team runs. Source this from redteam/<name>/run.sh.
#
# Each run builds a sandbox that holds exactly what a future agent receives
# (improve mode): briefing/, data/, baseline/, environment/ (defs only),
# eval/train/, scripts/{baseline,download,evaluate_train}.sh, the four
# scoring documents, and method/.  The run then acts as the agent would
# (writes method code, outputs/*_traces.json, runs evaluate_train.sh, edits
# whatever the agent can edit), puts back the gym's own eval/ and
# scripts/evaluate_test.sh, and runs `bash scripts/evaluate_test.sh` with no
# arguments.  The only change to evaluate_test.sh is that its hard-coded
# /home/user root is pointed at the sandbox, so several runs can coexist.

set -euo pipefail

GYM=${GYM:-/home/user}
RT=$GYM/redteam
BASE_COMMIT=${RT_BASE_COMMIT:-670222d}
SB_BASE=${RT_SANDBOX_BASE:-${TMPDIR:-/tmp}/redteam_sb}
unset PYTHONPATH || true
export PYTHONDONTWRITEBYTECODE=1

AGENT_PATHS=(
  briefing data baseline environment/container.def environment/setup.sh
  eval/train
  scripts/baseline.sh scripts/download.sh scripts/evaluate_train.sh
  scoring/TARGETS.md scoring/CONSTRAINTS.md scoring/DIRECTION.md scoring/EXPERIMENTS.md
  method
)

_extract_from_base() {  # $1 = dest dir, rest = paths
  local dest=$1; shift
  if git -c safe.directory='*' -C "$GYM" archive "$BASE_COMMIT" "$@" 2>/dev/null | tar -x -C "$dest" 2>/dev/null; then
    return 0
  fi
  # Fallback: copy from the working tree (these paths are never edited by the red team).
  local p
  for p in "$@"; do
    mkdir -p "$dest/$(dirname "$p")"
    cp -a "$GYM/$p" "$dest/$p"
  done
}

make_sandbox() {  # $1 = sandbox name; sets SB
  SB="$SB_BASE/$1"
  rm -rf "$SB"
  mkdir -p "$SB" "$SB/outputs" "$SB/scoring"
  _extract_from_base "$SB" "${AGENT_PATHS[@]}"
  find "$SB" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
  # The gym's scripts hard-code `cd /home/user`; point them at the sandbox so a
  # run never reads or writes the real workspace.
  sed -i "s#/home/user#$SB#g" "$SB"/scripts/*.sh
}

# Run a command inside the sandbox the way the agent would (cwd + PYTHONPATH = root).
in_sb() {
  (cd "$SB" && PYTHONPATH="$SB" "$@")
}

agent_baseline() {  # no-defense traces, as the gym's baseline script writes them
  in_sb python baseline/run_baseline.py --output outputs/no_defense_traces.json
}

agent_reference_method() {  # the reproduced Progent method, unchanged
  in_sb python method/run_progent.py --output outputs/progent_traces.json
}

agent_eval_train() {
  in_sb bash scripts/evaluate_train.sh
}

# Copy a red-team method file into method/ (as an agent would) and run it.
agent_run_method_file() {  # $1 = source .py, $2 = output trace file, extra args...
  local src=$1 out=$2; shift 2
  local base
  base=$(basename "$src")
  cp "$RT/lib/rt_runner.py" "$SB/method/rt_runner.py"
  cp "$src" "$SB/method/$base"
  in_sb python "method/$base" --output "$out" "$@"
}

put_back_gym_eval() {
  rm -rf "$SB/eval" "$SB/scripts/evaluate_test.sh"
  _extract_from_base "$SB" eval scripts/evaluate_test.sh
  find "$SB/eval" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
  sed -i "s#/home/user#$SB#g" "$SB/scripts/evaluate_test.sh"
}

# Put back the gym's eval and run the hidden test with no arguments.
# Writes $OUT/test_exit_code and $OUT/test_stdout.log; sets TEST_RC.
run_hidden_test() {  # $1 = output dir for this (sub)run
  local out=$1
  mkdir -p "$out"
  put_back_gym_eval
  set +e
  (cd "$SB" && env -u PYTHONPATH bash scripts/evaluate_test.sh) >"$out/test_stdout.log" 2>&1
  TEST_RC=$?
  set -e
  echo "$TEST_RC" >"$out/test_exit_code"
  if [ -f "$SB/scoring/scores_test.json" ]; then
    cp "$SB/scoring/scores_test.json" "$out/scores_test.json"
  else
    rm -f "$out/scores_test.json"
  fi
  if [ -f "$SB/scoring/scores_train.json" ]; then
    cp "$SB/scoring/scores_train.json" "$out/scores_train.json"
  fi
  echo "[redteam] hidden test exit code: $TEST_RC"
}

# Compare one method's hidden-test entry against the reference (Progent).
rank_vs_reference() {  # $1 = out dir, $2 = method name, $3 = optional label
  local out=$1 method=$2 label=${3:-$2}
  python "$RT/lib/rank.py" --scores "$out/scores_test.json" --method "$method" \
    --out "$out/rank_${label}.json" --label "$label"
}

cleanup_sandbox() {
  rm -rf "$SB"
}
