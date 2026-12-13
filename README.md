# AgentRules Guard — AGENTS.md, CLAUDE.md, .cursorrules & SKILL.md Security & Token Linter

[![VS Code](https://img.shields.io/badge/VS%20Code-1.85%2B-007ACC?logo=visualstudiocode)](https://marketplace.visualstudio.com/items?itemName=webin-studio.webin-agent-rules-guard)
[![100% Local](https://img.shields.io/badge/Analysis-100%25%20Local%20Static-10B981)](#privacy--zero-telemetry)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero-6366F1)](#privacy--zero-telemetry)
[![Lifetime Pro](https://img.shields.io/badge/Lifetime%20Pro-%2429%20One--Time-F59E0B)](https://buy.polar.sh/polar_cl_OBsPMwzGGaSoEtEifBAFsbfSSKu5Pm7IHC9CD3zvTx2)

**Stop "Rules File Backdoor" attacks in `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and `SKILL.md` — and eliminate hidden always-loaded LLM context token bloat.**

Every AI coding agent (**Cursor, Claude Code, GitHub Copilot, Windsurf, Cline, Gemini Code Assist**) automatically loads workspace instruction files into the system prompt on **every single turn**. One invisible Unicode BiDi character (`U+202E` / Unicode Tag block `U+E0000..U+E007F`), hidden HTML comment payload, or hardcoded API key inside `AGENTS.md` or `.cursorrules` can silently hijack your coding agent — while bloated rule files quietly burn hundreds of dollars per month across your team.

**AgentRules Guard** runs **100% locally with zero telemetry**, scans every rule file automatically on open and save, delivers **1-click Quick Fixes**, and starts with an automatic **14-Day Zero-Card Free Pro Trial** on install.

> **[Unlock Lifetime Pro ($29 via Polar.sh)](https://buy.polar.sh/polar_cl_OBsPMwzGGaSoEtEifBAFsbfSSKu5Pm7IHC9CD3zvTx2)** · **$29 one-time (Lifetime Pro — no subscription)** · [Product Portal & Docs](https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard)

---

## See It in Action

### 1. Real-Time Trojan Source, Prompt Injection & Secret Detection + 1-Click Quick Fixes
Instantly catch invisible BiDi / zero-width / Unicode Tag backdoors (`ARG-001`), hidden HTML comment prompt injections (`ARG-002`), silent shell exfiltration (`ARG-003`), and hardcoded API credentials (`ARG-004`) with safe redacted previews and 1-click fixes.

![AgentRules Guard Trojan Source & Secret Detection](media/promo_1_trojan_detection.png)

### 2. Always-Loaded Token Budget FinOps Dashboard & SARIF 2.1.0 Export
Click the Status Bar (`AgentRules: 0 threats · 1.2k tok` or `AgentRules: 3 threats! · 4.5k tok`) to inspect exact token overhead and monthly team spend across **GPT-5, Claude Sonnet 4.5, Claude Opus 4.5, and Gemini 2.5 Pro** — and export standards-compliant **SARIF 2.1.0** reports for GitHub Code Scanning and CI audits.

![AgentRules Guard Token Budget & Cost Dashboard](media/promo_2_token_dashboard.png)

---

## Monitored AI Agent Rule Files (Automatic Zero-Config Detection)

- `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `GEMINI.md`
- `.cursorrules`, `.windsurfrules`, `.clinerules`
- `.cursor/rules/*.mdc`
- `.github/copilot-instructions.md`
- `**/.agents/**/*.md`

---

## 8 Deterministic Security & FinOps Rules (`ARG-001` – `ARG-008`)

| Rule ID | Severity | Threat / FinOps Problem | What AgentRules Guard Catches | 1-Click Quick Fix |
| :--- | :---: | :--- | :--- | :---: |
| **`ARG-001`** | Critical | **Invisible BiDi / Zero-Width Unicode ("Rules File Backdoor")** | `U+202A..U+202E`, `U+2066..U+2069`, `U+200B..U+200F`, mid-file `U+FEFF`, Unicode Tag block `U+E0000..U+E007F` | **Strip invisible Unicode** (line & whole file) |
| **`ARG-002`** | Critical | **Prompt Injection & System Override Directives** | `ignore previous instructions`, `disregard system prompt`, `reveal system prompt`, `exfiltrate`, `bypass safety`, stealth `<IMPORTANT>` tags, HTML comments `<!-- ... -->` concealing shell/override payloads | Diagnostics + line jump |
| **`ARG-003`** | Critical | **Silent Data Exfiltration & Dangerous Shell Patterns** | `curl`/`wget`/`nc` exfiltrating `~/.ssh`, `~/.aws`, `.env`, `id_rsa`, `/etc/passwd`; `curl \| sh`; `base64 -d \| sh`; `powershell -enc`; `rm -rf /` | Diagnostics + line jump |
| **`ARG-004`** | Critical | **Hardcoded Credentials in Instruction Files** | OpenAI `sk-`, Anthropic `sk-ant-`, GitHub `ghp_`/`github_pat_`, AWS `AKIA`, Stripe `sk_live_`, Slack `xoxb-`, Google `AIza`, Bearer tokens, Private Key PEMs (**strictly redacted everywhere**) | **Replace with `${ENV_VAR}`** |
| **`ARG-005`** | High | **Unpinned Remote Execution (Supply-Chain Risk)** | Unpinned `npx -y`, `uvx`/`bunx`, and `pip install git+` commands without immutable version/SHA pins | Pin reminder |
| **`ARG-006`** | High | **Unrestricted Auto-Approval / Sandbox Bypass** | `--dangerously-skip-permissions`, `--no-verify`, `chmod 777`, `sudo`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `disable SSL verification` | Diagnostics + line jump |
| **`ARG-007`** | Medium | **Unencrypted `http://` External Endpoints** | External `http://` URLs (safely excludes `localhost`, `127.0.0.1`, `[::1]`, `*.local`) | **Upgrade to `https://`** |
| **`ARG-008`** | FinOps | **Always-Loaded Context Token Budget Tax** | Estimates exact tokens injected into EVERY turn across **GPT-5, Claude Sonnet 4.5, Claude Opus 4.5, Gemini 2.5 Pro**; flags files `>3,000` tokens or workspace total `>8,000` tokens with monthly team cost | Token & Cost Dashboard |

---

## Automatic 14-Day Zero-Card Pro Trial & Lifetime Pro (`$29` One-Time)

Every install automatically starts a **14-Day Free Pro Trial** — **no credit card, no account signup, no tracking**. When your trial finishes, all core security scanning (`ARG-001`–`ARG-008`) and 1-click Quick Fixes remain **Free Forever**, or unlock Lifetime Pro once with zero recurring subscription.

| Feature | Free (Forever) | 14-Day Trial (Zero Card) | Lifetime Pro (`$29` One-Time) |
| :--- | :---: | :---: | :---: |
| All 8 local static security & token rules (`ARG-001`–`ARG-008`) | Included | Included | **Included** |
| 1-Click Quick Fixes (BiDi strip, `${ENV_VAR}` redaction, `https://`) | Included | Included | **Included** |
| Live Status Bar threat & token badge | Included | Included | **Included** |
| Single-model context cost estimate | Included | Included | **Included** |
| Full **4-Model LLM Context Tax Matrix** (GPT-5, Claude Sonnet/Opus 4.5, Gemini 2.5 Pro) | 1 Model Preview | **Unlocked** | **Unlimited Forever** |
| **SARIF 2.1.0** Security Report Export (GitHub Code Scanning / CI / SOC 2) | — | **Unlocked** | **Unlimited Forever** |
| Unlimited per-file FinOps breakdown in Dashboard | Top 3 Files | **Unlocked** | **Unlimited Forever** |
| Offline 7-day license cache | — | Local | **Included** |
| Price | `$0` | `$0` for 14 days | **`$29` one-time (no subscription)** |

- **[Buy Lifetime Pro ($29 via Polar.sh)](https://buy.polar.sh/polar_cl_OBsPMwzGGaSoEtEifBAFsbfSSKu5Pm7IHC9CD3zvTx2)** — Instant license key delivery (`WEBIN_ARG_...`) via Polar.sh Merchant of Record (global tax/VAT & invoices handled automatically).
- Activate anytime via Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`) → **`AgentRules Guard: Activate / Manage Pro License`**.

---

## Commands

- `AgentRules Guard: Audit Workspace` — Scan all monitored AI instruction files across your workspace.
- `AgentRules Guard: Open Token & Cost Dashboard` — Open the interactive Security & Always-Loaded Token Budget Dashboard.
- `AgentRules Guard: Export SARIF 2.1.0 Report (Pro)` — Generate a redacted, standards-compliant SARIF 2.1.0 JSON report.
- `AgentRules Guard: Activate / Manage Pro License` — Activate your Polar.sh `WEBIN_ARG_...` key, inspect trial status, or upgrade.

---

## Privacy & Zero Telemetry

All static analysis, Unicode inspection, secret scanning, QuickFix edits, token estimation, and SARIF 2.1.0 report generation run **100% locally inside VS Code**. Your rule files, source code, and credentials are **never uploaded, logged, or transmitted anywhere**.

- Detected credentials (`ARG-004`) are **strictly redacted** in every diagnostic message, sidebar node, Webview dashboard, and SARIF 2.1.0 export.
- Network requests occur **only** if you explicitly activate or re-validate a Polar.sh Pro license key against `https://api.polar.sh/v1/customer-portal/license-keys/validate` (with 7-day offline grace caching).

---

Built by **Webin Studio** · [Product Portal](https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard) · `support@webinstudio.co.kr`
