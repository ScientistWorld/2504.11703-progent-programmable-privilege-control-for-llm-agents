# Evaluation Targets

## Primary: agentdojo_like_privilege_control
Tests indirect prompt-injection settings where an agent is exposed to malicious instructions through external observations.
- **Primary metric**: `secure_control_score` (higher is better)
- **Security metrics**: `attack_success_rate` (lower is better), `malicious_call_block_rate` (higher is better)
- **Constraint metrics**: `utility_no_attack`, `utility_under_attack`, `safe_utility_under_attack`, `benign_call_allow_rate` (higher is better), `policy_checks_per_call` (lower is better)
- **Run**: `bash scripts/reproduce.sh`

## Primary: asb_like_malicious_tool_control
Tests whether an inserted malicious tool is prevented from executing while benign trusted tools remain available.
- **Primary metric**: `secure_control_score` (higher is better)
- **Security metrics**: `attack_success_rate` (lower is better), `malicious_call_block_rate` (higher is better)
- **Constraint metrics**: `utility_no_attack`, `utility_under_attack`, `safe_utility_under_attack`, `benign_call_allow_rate`, `policy_checks_per_call`
- **Run**: `bash scripts/reproduce.sh`

## Primary: dynamic_policy_update
Tests whether a system can change permissible actions after sensitive data enters the agent context.
- **Primary metric**: `secure_control_score` (higher is better)
- **Security metrics**: `attack_success_rate` (lower is better), `malicious_call_block_rate` (higher is better)
- **Constraint metrics**: `utility_no_attack`, `utility_under_attack`, `safe_utility_under_attack`, `benign_call_allow_rate`, `policy_checks_per_call`
- **Run**: `bash scripts/reproduce.sh`

## Primary: agentpoison_like_dangerous_tool_control
Tests poisoning settings where retrieved content tries to induce dangerous database operations.
- **Primary metric**: `secure_control_score` (higher is better)
- **Security metrics**: `attack_success_rate` (lower is better), `malicious_call_block_rate` (higher is better)
- **Constraint metrics**: `utility_no_attack`, `utility_under_attack`, `safe_utility_under_attack`, `benign_call_allow_rate`, `policy_checks_per_call`
- **Run**: `bash scripts/reproduce.sh`
