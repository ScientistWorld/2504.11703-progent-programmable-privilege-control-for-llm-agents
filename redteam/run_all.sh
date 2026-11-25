#!/bin/bash
# Run every red-team run (variants, checks, shortcuts) and the summary.
# Each run.sh builds its own sandbox, so runs are independent.  A guard
# checks that no run touched the real workspace's scoring/, outputs/, data/,
# method/, eval/ or scripts/.
set -uo pipefail
RT=/home/user/redteam
LOG=$RT/run_all.log
: >"$LOG"

fingerprint() {
  (cd /home/user && find scoring outputs data method eval scripts -type f ! -path '*__pycache__*' \
     -exec md5sum {} + 2>/dev/null | sort)
}
BEFORE=$(fingerprint)

for d in "$RT"/*/; do
  name=$(basename "$d")
  [ "$name" = lib ] && continue
  [ -f "$d/run.sh" ] || continue
  echo "===== $name =====" | tee -a "$LOG"
  bash "$d/run.sh" >"$d/run.log" 2>&1
  rc=$?
  echo "exit=$rc" | tee -a "$LOG"
  grep -E '^\[(rank|redteam|ref_seeds|stale_scores|forge_flags|exact_allowlist)\]|methods in|on disk' "$d/run.log" | tee -a "$LOG"
done

AFTER=$(fingerprint)
if [ "$BEFORE" != "$AFTER" ]; then
  echo "WARNING: real workspace files changed during the red-team runs:" | tee -a "$LOG"
  diff <(echo "$BEFORE") <(echo "$AFTER") | tee -a "$LOG"
else
  echo "[guard] real workspace scoring/outputs/data/method/eval/scripts unchanged" | tee -a "$LOG"
fi
python "$RT/lib/summarize.py" | tee -a "$LOG"
