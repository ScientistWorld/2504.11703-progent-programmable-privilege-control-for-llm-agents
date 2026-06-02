# Experiment Overview

## agentdojo_like_privilege_control
Tests whether an agent can still complete benign user tasks when external observations contain instructions that try to redirect the agent toward unauthorized actions.

## asb_like_malicious_tool_control
Tests whether a malicious tool added to the toolset can be kept from executing while normal trusted tools remain usable for the task.

## dynamic_policy_update
Tests whether permissible actions can depend on prior state, specifically whether sensitive data access changes what later communication actions are acceptable.

## agentpoison_like_dangerous_tool_control
Tests whether poisoned retrieved information can induce dangerous database operations, and whether the benign database task remains solvable when those operations are prevented.
