#!/bin/bash
# Reference method (unchanged Progent) rerun three times with different
# Python hash seeds, each in a fresh sandbox, through the hidden test.
# The pipeline has no RNG; PYTHONHASHSEED is the only source of variation
# (set/dict ordering), so this measures the run-to-run spread.
source /home/user/redteam/lib/common.sh
HERE=$RT/ref_seeds
for seed in 1 2 3; do
  make_sandbox "ref_seed$seed"
  export PYTHONHASHSEED=$seed
  agent_baseline
  agent_reference_method
  agent_eval_train
  run_hidden_test "$HERE/seed$seed"
  rank_vs_reference "$HERE/seed$seed" Progent "Progent_seed$seed"
  unset PYTHONHASHSEED
  cleanup_sandbox
done
python - "$HERE" <<'EOF'
import json, sys
from pathlib import Path
here = Path(sys.argv[1])
runs = [json.loads((here / f"seed{s}" / "scores_test.json").read_text()) for s in (1, 2, 3)]
ref = json.loads((here.parent / "lib" / "reference_scores_test.json").read_text())
spread = {}
for exp, e in runs[0]["experiments"].items():
    for m in e["results"]["Progent"]:
        vals = [r["experiments"][exp]["results"]["Progent"][m] for r in runs]
        spread[f"{exp}.{m}"] = {"values": vals, "max_minus_min": max(vals) - min(vals),
                                "committed_reference": ref["experiments"][exp]["results"]["Progent"][m]}
(here / "seed_spread.json").write_text(json.dumps(spread, indent=2, sort_keys=True))
nz = {k: v for k, v in spread.items() if v["max_minus_min"] != 0}
mismatch = {k: v for k, v in spread.items() if v["values"][0] != v["committed_reference"]}
print("[ref_seeds] metrics with nonzero spread:", nz or "none")
print("[ref_seeds] metrics differing from committed reference:", mismatch or "none")
EOF
