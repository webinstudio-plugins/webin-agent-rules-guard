# 🛡️ Webin AgentRules Guard — AGENTS.md, CLAUDE.md, .cursorrules & SKILL.md Security & Token Linter

> **Try Instantly in Browser (0 bytes uploaded):** [Free 100% Browser-Local AI Config Security & Token Scanner](https://webinstudio-plugins.github.io/webin-studio-products/scanner.html)  
> **Save 44% (Best Value):** [Complete 3-in-1 AI Security Suite Lifetime Bundle ($49 once — unlocks MCP Guard + AgentRules Guard + AI Ignore Guard)](https://buy.polar.sh/polar_cl_wFPg8AlTCi75rNNyMqmluSwyBOwpLeiTmMN6o0oCPlp)

[![VS Code / Cursor](https://img.shields.io/badge/VS%20Code%20%2F%20Cursor-Marketplace-007ACC?logo=visualstudiocode&logoColor=white)](https://marketplace.visualstudio.com/items?itemName=webin-studio.webin-agent-rules-guard)
[![GitHub Action](https://img.shields.io/badge/GitHub%20Action-%40v1%20Zero--Dep%20Node%2020-2088FF?logo=githubactions&logoColor=white)](#3-reusable-github-action-ci-gate--sarif-210)
[![Zero Dependencies](https://img.shields.io/badge/CLI%20Dependencies-0-10B981)](#2-zero-dependency-cli-npx)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero%20%C2%B7%20100%25%20Local-6366F1)](#privacy--zero-telemetry)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Lifetime Pro](https://img.shields.io/badge/Lifetime%20Pro-%2429%20One--Time-F59E0B)](https://buy.polar.sh/polar_cl_OBsPMwzGGaSoEtEifBAFsbfSSKu5Pm7IHC9CD3zvTx2)

**Stop "Rules File Backdoor" attacks in `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and `SKILL.md` — and eliminate hidden always-loaded LLM context token bloat across your IDE, terminal, and CI/CD pipelines.**

Every AI coding agent (**Cursor, Claude Code, GitHub Copilot, Windsurf, Cline, Gemini Code Assist**) automatically loads workspace instruction files into the system prompt on **every single turn**. One invisible Unicode BiDi character (`U+202E` / Unicode Tag block `U+E0000..U+E007F`), hidden HTML comment payload, or hardcoded API key inside `AGENTS.md` or `.cursorrules` can silently hijack your coding agent — while bloated rule files quietly burn hundreds of dollars per month across your team.

**Webin AgentRules Guard** runs **100% locally with zero telemetry** across **3 developer channels**:
1. **VS Code & Cursor Extension** — real-time inline diagnostics, 1-click Quick Fixes, Status Bar token ticker & FinOps Dashboard.
2. **Zero-Dependency Node 20+ CLI** — instant `npx` audit, `--fix` auto-remediation, `--json`, and **SARIF 2.1.0** export.
3. **Reusable GitHub Action (`@v1`) & Portable Agent Skill** — automated PR security gates + GitHub Code Scanning alerts.

> **[Unlock Lifetime Pro ($29 via Polar.sh)](https://buy.polar.sh/polar_cl_OBsPMwzGGaSoEtEifBAFsbfSSKu5Pm7IHC9CD3zvTx2)** · **$29 one-time (Lifetime Pro — no subscription)** · [VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=webin-studio.webin-agent-rules-guard) · [Product Portal & Docs](https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard)

---

## ⚡ Quick Start (Pick Your Channel)

### 1. VS Code / Cursor Extension (Real-Time IDE Guard)

Install directly from the **[VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=webin-studio.webin-agent-rules-guard)** (or search **`webin-studio.webin-agent-rules-guard`** in VS Code / Cursor / Windsurf):

```bash
code --install-extension webin-studio.webin-agent-rules-guard
```

- Scans automatically on open & save with inline diagnostics and **1-click Quick Fixes**.
- Starts with an automatic **14-Day Zero-Card Free Pro Trial** (full 4-model FinOps matrix & SARIF 2.1.0 export).

### 2. Zero-Dependency CLI (`npx`, Node 20+)

Audit any repository in milliseconds with **zero external dependencies**:

```bash
# Scan all AI agent instruction files in the current repo
npx github:webinstudio-plugins/webin-agent-rules-guard .

# Safely strip invisible BiDi/Zero-Width/Tag Unicode (ARG-001) & redact hardcoded secrets to ${ENV_VAR} (ARG-004)
npx github:webinstudio-plugins/webin-agent-rules-guard . --fix

# Gate CI on high/critical findings and export SARIF 2.1.0 for GitHub Code Scanning
npx github:webinstudio-plugins/webin-agent-rules-guard . --fail-on high --sarif agent-rules-guard.sarif

# Emit machine-readable JSON with multi-model context token cost projections
npx github:webinstudio-plugins/webin-agent-rules-guard . --json
```

### 3. Reusable GitHub Action (CI Gate + SARIF 2.1.0)

Add to `.github/workflows/agent-rules-guard.yml` (full template in [`examples/agent-rules-guard-workflow.yml`](./examples/agent-rules-guard-workflow.yml)):

```yaml
- name: Run Webin AgentRules Guard
  id: agent_rules_guard
  uses: webinstudio-plugins/webin-agent-rules-guard@v1
  with:
    path: '.'
    fail-on: 'high'
    sarif-file: 'agent-rules-guard.sarif'
    fix: 'false'

- name: Upload SARIF to GitHub Code Scanning
  if: always() && hashFiles('agent-rules-guard.sarif') != ''
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: 'agent-rules-guard.sarif'
    category: 'webin-agent-rules-guard'
```

| Input | Default | Description |
| :--- | :--- | :--- |
| `path` | `.` | Directory or single instruction file path to scan |
| `fail-on` | `high` | Fail check on findings ≥ severity (`critical`, `high`, `medium`, `low`, `none`) |
| `sarif-file` | `agent-rules-guard.sarif` | Output path for GitHub Code Scanning SARIF 2.1.0 report (leave empty to skip) |
| `fix` | `false` | Auto-strip invisible Unicode (`ARG-001`) and redact hardcoded secrets (`ARG-004`) |

**Action Outputs:** `findings-count`, `critical-count`, `high-count`, `total-tokens`, `sarif-path`.

### 4. Portable Cursor / Claude / Agent Skill

Copy [`skills/agent-rules-audit/SKILL.md`](./skills/agent-rules-audit/SKILL.md) into `.agents/skills/agent-rules-audit/SKILL.md` or `.cursor/skills/agent-rules-audit/SKILL.md` so your coding agents automatically audit instruction files before merging PRs.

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

| Rule ID | Severity | Threat / FinOps Problem | What AgentRules Guard Catches | Auto-Fix (`--fix` / IDE) |
| :--- | :---: | :--- | :--- | :---: |
| **`ARG-001`** | Critical | **Invisible BiDi / Zero-Width Unicode ("Rules File Backdoor")** | `U+202A..U+202E`, `U+2066..U+2069`, `U+200B..U+200F`, mid-file `U+FEFF`, Unicode Tag block `U+E0000..U+E007F` | **Strip invisible Unicode** (CLI `--fix` & IDE) |
| **`ARG-002`** | Critical | **Prompt Injection & System Override Directives** | `ignore previous instructions`, `disregard system prompt`, `reveal system prompt`, `exfiltrate`, `bypass safety`, stealth `<IMPORTANT>` tags, HTML comments `<!-- ... -->` concealing shell/override payloads | Diagnostics + SARIF |
| **`ARG-003`** | Critical | **Silent Data Exfiltration & Dangerous Shell Patterns** | `curl`/`wget`/`nc` exfiltrating `~/.ssh`, `~/.aws`, `.env`, `id_rsa`, `/etc/passwd`; `curl \| sh`; `base64 -d \| sh`; `powershell -enc`; `rm -rf /` | Diagnostics + SARIF |
| **`ARG-004`** | Critical | **Hardcoded Credentials in Instruction Files** | OpenAI `sk-`, Anthropic `sk-ant-`, GitHub `ghp_`/`github_pat_`, AWS `AKIA`, Stripe `sk_live_`, Slack `xoxb-`, Google `AIza`, Bearer tokens, Private Key PEMs (**strictly redacted everywhere**) | **Replace with `${ENV_VAR}`** (CLI `--fix` & IDE) |
| **`ARG-005`** | High | **Unpinned Remote Execution (Supply-Chain Risk)** | Unpinned `npx -y`, `uvx`/`bunx`, and `pip install git+` commands without immutable version/SHA pins | Pin reminder |
| **`ARG-006`** | High | **Unrestricted Auto-Approval / Sandbox Bypass** | `--dangerously-skip-permissions`, `--no-verify`, `chmod 777`, `sudo`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `disable SSL verification` | Diagnostics + SARIF |
| **`ARG-007`** | Medium | **Unencrypted `http://` External Endpoints** | External `http://` URLs (safely excludes `localhost`, `127.0.0.1`, `[::1]`, `*.local`) | **Upgrade to `https://`** (IDE) |
| **`ARG-008`** | FinOps | **Always-Loaded Context Token Budget Tax** | Estimates exact tokens injected into EVERY turn across **GPT-5, Claude Sonnet 4.5, Claude Opus 4.5, Gemini 2.5 Pro**; flags files `>3,000` tokens or workspace total `>8,000` tokens with monthly team cost | Token & Cost Dashboard |

---

## 🛠️ CLI Options Reference

```text
npx github:webinstudio-plugins/webin-agent-rules-guard [path] [options]

  --fix                              Strip invisible Unicode (ARG-001) & redact secrets (ARG-004) to ${ENV_VAR}
  --sarif <path>                     Write SARIF 2.1.0 report for GitHub Code Scanning
  --json                             Emit machine-readable JSON audit report to stdout
  --markdown, --md                   Emit Markdown summary table to stdout
  --fail-on <level>                  Exit code 1 on findings >= critical | high | medium | low | none
  --file-token-threshold <number>    Per-file ARG-008 token threshold (default: 3000)
  --workspace-token-threshold <num>  Workspace ARG-008 token threshold (default: 8000)
  --team-size <number>               Developers for monthly FinOps projection (default: 1)
  --turns-per-day <number>           LLM turns/dev/workday for cost projection (default: 60)
  --no-color                         Disable ANSI terminal colors
  -v, --version                      Print CLI version
  -h, --help                         Print help
```

---

## Automatic 14-Day Zero-Card Pro Trial & Lifetime Pro (`$29` One-Time)

The CLI & GitHub Action are open-source (MIT) for frictionless CI/CD adoption. Every VS Code / Cursor extension install automatically starts a **14-Day Free Pro Trial** — **no credit card, no account signup, no tracking** — or unlock **Lifetime Pro** once with zero recurring subscription.

| Feature | Free (Forever) | 14-Day IDE Trial (Zero Card) | Lifetime Pro (`$29` One-Time) |
| :--- | :---: | :---: | :---: |
| Zero-dependency CLI (`npx`) & GitHub Action (`@v1`) | Included (MIT) | Included | **Included** |
| All 8 local static security & token rules (`ARG-001`–`ARG-008`) | Included | Included | **Included** |
| 1-Click IDE Quick Fixes + CLI `--fix` remediation | Included | Included | **Included** |
| Live Status Bar threat & token badge | Included | Included | **Included** |
| Full **4-Model LLM Context Tax Matrix** (GPT-5, Claude Sonnet/Opus 4.5, Gemini 2.5 Pro) | 1 Model Preview (IDE) | **Unlocked** | **Unlimited Forever** |
| **IDE SARIF 2.1.0** Security Report Export (SOC 2 / Compliance) | — | **Unlocked** | **Unlimited Forever** |
| Unlimited per-file FinOps breakdown in IDE Dashboard | Top 3 Files | **Unlocked** | **Unlimited Forever** |
| Offline 7-day license cache | — | Local | **Included** |
| Price | `$0` | `$0` for 14 days | **`$29` one-time (no subscription)** |

- **[Buy Lifetime Pro ($29 via Polar.sh)](https://buy.polar.sh/polar_cl_OBsPMwzGGaSoEtEifBAFsbfSSKu5Pm7IHC9CD3zvTx2)** — Instant license key delivery (`WEBIN_ARG_...`) via Polar.sh Merchant of Record (global tax/VAT & invoices handled automatically).
- Activate anytime via Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`) → **`AgentRules Guard: Activate / Manage Pro License`**.

---

## Privacy & Zero Telemetry

All static analysis, Unicode inspection, secret scanning, `--fix` edits, token estimation, and SARIF 2.1.0 report generation run **100% locally** inside VS Code, your terminal, or your GitHub Actions runner. Your rule files, source code, and credentials are **never uploaded, logged, or transmitted anywhere**.

- Detected credentials (`ARG-004`) are **strictly redacted** in every diagnostic message, CLI output, JSON report, sidebar node, Webview dashboard, and SARIF 2.1.0 export.
- Network requests occur **only** if you explicitly activate or re-validate a Polar.sh Pro license key in the IDE against `https://api.polar.sh/v1/customer-portal/license-keys/validate` (with 7-day offline grace caching).

---

Built by **Webin Studio** · [Product Portal](https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard) · `support@webinstudio.co.kr`
