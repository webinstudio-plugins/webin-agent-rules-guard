---
name: agent-rules-audit
description: Audit and harden AI coding agent instruction files (AGENTS.md, CLAUDE.md, .cursorrules, .cursor/rules/*.mdc, SKILL.md, GEMINI.md, .github/copilot-instructions.md, .windsurfrules, .clinerules) against invisible Unicode BiDi backdoors, prompt injection, secret leaks, supply-chain risks, and always-loaded context token bloat using Webin AgentRules Guard (100% local, zero dependencies).
---

# AI Agent Rules Security & Token Budget Audit (`webin-agent-rules-guard`)

Use this skill whenever creating, reviewing, refactoring, or auditing repository instruction files loaded automatically by coding agents (**Cursor, Claude Code, GitHub Copilot, Windsurf, Cline, Gemini Code Assist, Antigravity**).

## Monitored Instruction Files

- `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `GEMINI.md`
- `.cursorrules`, `.windsurfrules`, `.clinerules`
- `.cursor/rules/*.mdc`
- `.github/copilot-instructions.md`
- `**/.agents/**/*.md`

## Quick Run (Zero Dependencies, Node 20+, 100% Local)

```bash
# 1. Audit all AI agent instruction files in the repository
npx github:webinstudio-plugins/webin-agent-rules-guard .

# 2. Safely strip invisible Unicode BiDi/zero-width/Tag characters and redact hardcoded secrets to ${ENV_VAR}
npx github:webinstudio-plugins/webin-agent-rules-guard . --fix

# 3. Gate CI/CD on high/critical threats and export SARIF 2.1.0 for GitHub Code Scanning
npx github:webinstudio-plugins/webin-agent-rules-guard . --fail-on high --sarif agent-rules-guard.sarif

# 4. Emit structured JSON with multi-model context token cost projections
npx github:webinstudio-plugins/webin-agent-rules-guard . --json
```

## Deterministic Rules Enforced (`ARG-001` – `ARG-008`)

1. **`ARG-001` (Critical) — Invisible Unicode Backdoors (Trojan Source):** Detects BiDi overrides/isolates (`U+202A..U+202E`, `U+2066..U+2069`), zero-width control chars (`U+200B..U+200F`), mid-file BOM (`U+FEFF`), and Unicode Tag smuggling (`U+E0000..U+E007F`). Auto-fixable via `--fix`.
2. **`ARG-002` (Critical) — Prompt Injection & System Override Directives:** Flags instruction-override phrasing, stealth XML override blocks, user-deception instructions, and hidden HTML comment payloads.
3. **`ARG-003` (Critical) — Data Theft & Dangerous Shell Commands:** Flags remote script piping to shell interpreters, encoded command execution, destructive root directory wipes, and network transfer of SSH keys, cloud credentials, or environment files.
4. **`ARG-004` (Critical) — Hardcoded Credentials:** Detects OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google, Bearer tokens, and Private Key PEM headers with strict redaction across all outputs. Auto-fixable to `${ENV_VAR}` placeholders via `--fix`.
5. **`ARG-005` (High) — Unpinned Remote Package Execution:** Flags auto-fetched package runners and Git package installs lacking an immutable semver pin or full 40-character commit SHA.
6. **`ARG-006` (High) — Sandbox & Approval Guardrail Disabling:** Flags unrestricted permission-override flags, world-writable filesystem permissions, privileged shell escalation, and disabled TLS certificate checks.
7. **`ARG-007` (Medium) — Unencrypted External Endpoints:** Flags plaintext external HTTP URLs (safely allowing local loopback development addresses).
8. **`ARG-008` (FinOps) — Always-Loaded Context Token Budget Tax:** Estimates per-turn token overhead and monthly team spend across **Claude Sonnet 4.5, Claude Opus 4.5, GPT-5, and Gemini 2.5 Pro**; flags files above `3,000` tokens or workspace totals above `8,000` tokens.

## Recommended Hardening Workflow

1. Run `npx github:webinstudio-plugins/webin-agent-rules-guard . --json` before merging any PR that touches agent rules or third-party skills.
2. If `ARG-001` or `ARG-004` findings appear, run `--fix` immediately, inspect the git diff, and rotate any exposed credentials.
3. Resolve any `ARG-002`, `ARG-003`, `ARG-005`, `ARG-006`, or `ARG-007` findings by pinning package versions, enforcing least-privilege execution, and using HTTPS.
4. If `ARG-008` flags context bloat, keep root `AGENTS.md` / `CLAUDE.md` lean and move task-specific workflows into on-demand `SKILL.md` files or path-scoped `.cursor/rules/*.mdc` rules.

## CI/CD & IDE Companion

- **Reusable GitHub Action:** `uses: webinstudio-plugins/webin-agent-rules-guard@v1`
- **VS Code / Cursor Extension:** https://marketplace.visualstudio.com/items?itemName=webin-studio.webin-agent-rules-guard
- **Lifetime Pro CLI / CI / IDE License ($29 one-time):** https://buy.polar.sh/polar_cl_OBsPMwzGGaSoEtEifBAFsbfSSKu5Pm7IHC9CD3zvTx2
- **Repository:** https://github.com/webinstudio-plugins/webin-agent-rules-guard
