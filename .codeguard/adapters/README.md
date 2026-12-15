# CodeGuard Plug-and-Play Adapters (Tree-sitter AST Powered)

Binary command: `codeguard`

## 1. Antigravity (Recommended: 1-command Plugin Bundle)
Run:
```sh
codeguard init --antigravity
```
*(If your GUI IDE does not inherit `~/.cargo/bin` in `PATH`, pass `--absolute-paths` for local use — do not commit machine-specific paths.)*

This installs `.agents/plugins/codeguard/` containing:
- `plugin.json` — plugin manifest (auto-discovered by Antigravity)
- `mcp_config.json` — registers all 10 CodeGuard MCP tools
- `hooks.json` — wires `PreToolUse`, `PostToolUse`, and `Stop` hooks natively
- `rules/AGENTS.md` — compact workflow reminder

## 2. Cursor / Claude Code / VS Code / Windsurf / Codex CLI
- **MCP:** copy `.codeguard/adapters/mcp.json` into `.cursor/mcp.json` or `.mcp.json`
- **Cursor hooks:** copy `.codeguard/adapters/cursor-hooks.json` -> `.cursor/hooks.json`
- **Claude Code hooks:** merge `.codeguard/adapters/claude-hooks.json` -> `.claude/settings.json`

## 3. Universal Git Pre-Commit Hook
Add to `.githooks/pre-commit`:
```sh
codeguard hook pre-commit
```

## 4. Human Visual Inspection Commands
```sh
codeguard audit --format md      # Inspect full hardcode / deadcode (AST) / duplicate map
codeguard baseline               # Snapshot baseline (enables Ratchet mode)
codeguard check                  # Check modified files only (git diff)
codeguard reuse Permission       # Search reusable symbols/components
```
