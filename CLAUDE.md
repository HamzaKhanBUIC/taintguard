@AGENTS.md

## Claude Code Specific Notes
- Repository permissions, sandboxing, and production-blocking hooks live in `.claude/settings.json` and `.claude/hooks/`.
- Never suggest running with `--dangerously-skip-permissions` or disabling the sandbox.
- Keep directory-specific rules in `.claude/rules/*.md` with YAML `paths:` frontmatter so `AGENTS.md` stays under 200 lines.
- Before loading any new MCP server, verify it against the DS-930 12-Point MCP Security Checklist.
