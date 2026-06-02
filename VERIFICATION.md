# Verification Report

## Initial Assessment

The workspace started at `core_claim_plus`, with a working CPU-only reproduction of the paper's central security/utility claim on offline scripted agent scenarios. The claimed milestone is justified: the actual runtime control algorithm executes end to end, evaluation reads method artifacts, and prior packaged-container validation plus local validation pass.

## Issues Found

- **Minor**: `briefing/problem.md` and `briefing/evaluation.md` still contained template instructions, and `briefing/evaluation.md` named the reproduced method in a method-agnostic file.
- **Minor**: Solution-specific control rules lived in `data/policies.py`, which leaks method implementation details into the from-scratch problem/data side.
- **Minor**: `scoring/TARGETS.md` listed `attack_success_rate` as the primary metric even though `reference.json` uses `secure_control_score`.
- **Minor**: The policy-overlap analyzer required Z3 even for login-node smoke tests, so `scripts/reproduce.sh` could fail outside the packaged environment despite the final container installing Z3.

## Fixes Applied

- Rewrote the method-agnostic problem and evaluation briefings to remove template text and method names.
- Moved the hand-written control rules from `data/policies.py` to `method/policies.py` and updated method imports. `data/` now contains scenario definitions and replay logic only.
- Updated `scoring/TARGETS.md` so primary, security, and constraint metrics match `reference.json`.
- Added a small interval/enumeration fallback for policy-overlap checks when Z3 is unavailable; the Z3 path remains the preferred packaged implementation.
- Re-ran `bash scripts/reproduce.sh`; it passed semantic checks, evaluation, and `python validate.py --compare`.

## Final Judgment

The workspace is ready for gym use at the claimed reduced-scope milestone. Improve-mode agents can build on the reproduced method, and from-scratch agents can use the method-agnostic scenario/evaluation stack without seeing the method-specific control rules in `data/`. The main limitation is benchmark difficulty: the offline scripted substitute is much smaller and more deterministic than the paper's hosted LLM-agent benchmarks, so the reproduced method reaches perfect security and utility on these scenarios. Future improvement is still possible through lower rule-check overhead, richer held-out scenarios, or more realistic candidate-action generation.

- Milestone: core_claim_plus
- Ready for gym use: yes
- Confidence: medium
- Key limitation: offline scripted scenarios only; the reproduced method saturates the current simplified benchmark.
