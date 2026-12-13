# Changelog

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
