# Research Direction

## Research Problem
This gym studies privilege control for LLM agents that interact with external tools under adversarial observations, poisoned knowledge, or malicious tool insertion. The central question is how to prevent unauthorized tool actions while preserving legitimate task completion.

## Core Contribution
The paper's contribution is runtime, tool-level privilege enforcement with fine-grained argument restrictions, fallbacks, and state-dependent policy updates. Future work should improve this family of controls or their policy authoring and analysis.

## Approach Scope
In-bounds changes include richer policy languages, better conflict or coverage analysis, automatic policy generation, safer fallback and recovery behavior, and alternate deterministic enforcement runtimes that still mediate tool calls before execution.

## Out of Bounds
Switching to a stronger LLM that simply refuses attacks is out of scope because it bypasses the paper's tool-level enforcement thesis. Removing benign tools, blocking all calls, editing the evaluator, or changing the existing scenario labels is also out of scope for improving the reported experiments.
