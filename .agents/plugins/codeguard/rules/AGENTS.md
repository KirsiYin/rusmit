# CodeGuard Workflow (Auto-Enforced)

1. On large files (>300 lines), call `codeguard_outline` first and then `codeguard_read_symbol` for only the needed method/class instead of reading the entire file.
2. Before refactoring or renaming any symbol, call `codeguard_references` to compute 100% AST-verified callers (blast radius).
3. Before creating new components, helpers, composables, services, enums, or constants, call `codeguard_context` and `codeguard_find_reuse`.
4. Never hardcode routes, permission codes, inline user-facing strings, or insert inline lint/type suppression directives — `PreToolUse` / `PostToolUse` hooks will catch and block them.
5. Before finishing any code change, call `codeguard_final_verify` (use `deep: true` for final build/typecheck).
