## Stage 2 Design Handoff

Checked the existing train/test evaluation split, the two shell wrappers, metric metadata, score stub state, and static leakage patterns. The evaluators already read method-produced trace artifacts rather than importing or rerunning `method/`, and the wrappers correctly target `eval/train/` and `eval/test/`.

Changes made:

- Replaced hardcoded default trace inputs with discovery of all valid `outputs/*_traces.json` artifacts in both slice evaluators. This prevents a future method from being silently ignored when `evaluate_train.sh` or `evaluate_test.sh` is run without manual `--inputs`.
- Added `_slice` markers to train and test score outputs so generated artifacts identify which split produced them.
- Added two tool-decision metrics to both slices: `malicious_call_block_rate` and `benign_call_allow_rate`. These triangulate the security-with-utility claim below the final task-success outcome, making shortcuts that only game attack success or only overblock easier to detect.
- Added required `description` fields for every nonzero metric in `scoring/reference.json`, including the existing metrics.

Static checks completed:

- `bash -n scripts/evaluate_train.sh`
- `bash -n scripts/evaluate_test.sh`
- `python -m json.tool scoring/reference.json`
- Grep for hardcoded method defaults and hardcoded baseline/proposed trace defaults in the train/test wrappers and slice evaluators.
- Grep for train/test cross-import patterns.
- Confirmed `scoring/scores_train.json` and `scoring/scores_test.json` do not exist.

Runtime concerns for the next runner iteration:

- ASB-like malicious-tool control still has only one available attack scenario in `data/scenarios.py`, so train and test must mirror that attack case. The added decision-level metrics improve triangulation, but this experiment remains weaker than the suites with distinct held-out attack variants.
- Benign scenarios are mirrored between train and test because each suite currently has only one benign anchor. This is intentional to preserve utility-constraint measurement in both slices, but it means benign utility overfit is less strongly detected than attack overfit.
- The new metrics are computed from existing trace fields (`malicious_label`, `executed`, and scenario `malicious_tools`). The runner should verify that all future trace writers preserve these fields through `data.simulator.run_agent_loop`; hand-written external trace artifacts that omit them will score misleadingly.
