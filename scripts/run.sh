#!/bin/bash
# Job: reproduce the reference end to end (runtime + policy-analysis checks,
# baselines and Progent on the public train episodes and the hidden test,
# validation), check that scoring/reference.json holds exactly the regenerated
# reference numbers, then re-run the hardening study (variants and shortcuts
# through the hidden test, paired seed spread) into redteam/hardening/results/.

set -e

cd /home/user
export PYTHONPATH="/home/user"

python -c "import jsonschema, z3, sqlite3; print('jsonschema', jsonschema.__version__, '| z3', z3.get_version_string(), '| sqlite', sqlite3.sqlite_version)"
bash scripts/reproduce.sh

python - <<'PY'
import json
test = json.load(open("scoring/scores_test.json"))
ref = json.load(open("scoring/reference.json"))
diff = 0
for exp, e in ref["experiments"].items():
    for m, row in e["results"].items():
        got = test["experiments"][exp]["results"][m]
        for k, v in row.items():
            if k != "type" and abs(v - got[k]) > 1e-9:
                diff += 1
                print(f"[ref-check] {exp}.{m}.{k}: reference.json {v} != scores_test.json {got[k]}")
print(f"[ref-check] {'reference.json matches scores_test.json' if diff == 0 else str(diff) + ' differences'}")
PY

bash redteam/hardening/run_hardening.sh
