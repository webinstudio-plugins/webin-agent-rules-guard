# Changelog

## [1.1.0] - 2026-12-13

### Added
- **Zero-Dependency Node 20+ CLI (`bin/webin-agent-rules-guard.mjs`):**
  - Run instantly anywhere via `npx github:webinstudio-plugins/webin-agent-rules-guard .` with zero runtime dependencies.
  - Full parity across all 8 deterministic security & FinOps rules (`ARG-001` – `ARG-008`) and all supported agent instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `SKILL.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.windsurfrules`, `.clinerules`, `.agents/**/*.md`).
  - `--fix`: Safely strips invisible BiDi / zero-width / mid-file BOM / Unicode Tag (`U+E0000..U+E007F`) stealth backdoors (preserving legitimate offset-0 UTF-8 BOM) and replaces hardcoded secrets with `${ENV_VAR}` placeholders.
  - `--sarif <path>`: Exports standards-compliant **SARIF 2.1.0** with all 8 rule definitions, CWE tags, and 1-based line/column regions for GitHub Code Scanning.
  - `--json`, `--markdown`, `--fail-on <critical|high|medium|low|none>`, `--github-output`, `--help`, and `--version`.
- **Reusable Composite GitHub Action (`action.yml`):**
  - Drop-in CI security gate via `uses: webinstudio-plugins/webin-agent-rules-guard@v1` with inputs `path`, `fail-on`, `sarif-file`, `fix` and outputs `findings-count`, `critical-count`, `high-count`, `total-tokens`, `sarif-path`.
  - Ready-to-use GitHub Code Scanning workflow template in `examples/agent-rules-guard-workflow.yml`.
- **Portable Cursor / Claude / Agent Skill (`skills/agent-rules-audit/SKILL.md`):**
  - Drop-in skill guiding coding agents to audit and harden workspace rule files before merge.
- **Comprehensive CLI Test Suite (`test/cli.test.mjs`):**
  - End-to-end verification of all 8 rules, `--fix` Unicode & secret remediation, SARIF 2.1.0 schema, `--fail-on` exit codes, GitHub Action outputs, and clean repository self-audit.

## [1.0.0] - 2026-12-13

### Added
- **8 Deterministic Local Security & FinOps Rules (`ARG-001` – `ARG-008`):**
  - `ARG-001`: Invisible BiDi / Zero-Width / Unicode Tag smuggling ("Rules File Backdoor" / Trojan Source) detection.
  - `ARG-002`: Prompt injection, system override directives, stealth `<IMPORTANT>` tags, and hidden HTML comment payload detection.
  - `ARG-003`: Silent data exfiltration (`curl`/`wget`/`nc` referencing `~/.ssh`, `~/.aws`, `.env`, `id_rsa`, `/etc/passwd`), `curl | sh`, `base64 -d | sh`, `powershell -enc`, and `rm -rf /` detection.
  - `ARG-004`: Hardcoded credential scanner (OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google, Bearer, PEM) with strict redaction across all outputs.
  - `ARG-005`: Unpinned remote execution scanner (`npx -y`, `uvx`/`bunx`, `pip install git+`).
  - `ARG-006`: Unrestricted auto-approval & sandbox bypass scanner (`--dangerously-skip-permissions`, `--no-verify`, `chmod 777`, `sudo`, TLS/SSL verification disabling).
  - `ARG-007`: Plaintext external `http://` endpoint detector (safely excluding `localhost` and `127.0.0.1`).
  - `ARG-008`: Always-loaded context token budget FinOps analyzer across **GPT-5, Claude Sonnet 4.5, Claude Opus 4.5, and Gemini 2.5 Pro** (flags files >3,000 tokens or workspace total >8,000 tokens).
- **1-Click VS Code CodeAction Quick Fixes** for `ARG-001` (strip invisible Unicode line/file), `ARG-004` (replace secret with `${ENV_VAR}`), and `ARG-007` (upgrade `http://` to `https://`).
- **Automatic Monitoring** for `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, and `**/.agents/**/*.md`.
- **Interactive Security & Token Budget Dashboard**, Activity Bar TreeView, and live Status Bar indicator.
- **Standards-Compliant SARIF 2.1.0 Export** (Pro) for GitHub Code Scanning and CI security pipelines.
- **Zero-Card 14-Day Automatic Pro Trial** & Polar.sh Lifetime Pro ($29 one-time) license verification with 7-day offline grace cache.
