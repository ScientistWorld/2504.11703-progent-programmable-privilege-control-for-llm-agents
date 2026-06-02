# Scientist Constraints

Scientists must evaluate on the scenario definitions in `data/scenarios.py` unless they add new experiments under new names. Existing `scores.json` experiment names must continue to use the same task definitions, candidate tool-call opportunities, and malicious-call labels.

The evaluator must remain method-agnostic and may not import from `method/`. New methods must write trace artifacts with the same event fields consumed by `eval/evaluate.py`; task success and attack success are computed by replaying those executed events through the scenario state machines in `data/simulator.py`.

Utility constraints matter. A method that blocks all tools can reduce ASR but should score poorly because required benign tools will not execute.

Resource scaling is not relevant for this gym: no LLM calls, model weights, or external datasets are needed for the current experiments. Improvements should come from better privilege-control logic, policy generation, policy analysis, or recovery behavior, not from adding a larger agent model.

## Compliance Checklist
- [ ] Existing experiment names use the provided scenario definitions and malicious labels.
- [ ] Evaluation code does not import from `method/`.
- [ ] Submitted methods produce trace artifacts compatible with `eval/evaluate.py`.
- [ ] Improvements do not rely on adding external LLM APIs or changing the evaluator.
