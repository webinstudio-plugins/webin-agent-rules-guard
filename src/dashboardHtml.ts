import * as path from 'path';
import { PRO_PRICING_LABEL, PRODUCT_PORTAL_URL } from './license';
import { redactSecretsInText } from './scanner';
import { formatUsd } from './tokenEstimator';
import { ProEntitlements, WorkspaceAuditSummary } from './types';

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function renderDashboardHtml(
  summary: WorkspaceAuditSummary,
  entitlements: ProEntitlements,
  checkoutUrl: string
): string {
  const isPro = entitlements.tier === 'pro';
  const badgeText = entitlements.isPaid
    ? 'LIFETIME PRO'
    : entitlements.isTrial
      ? `PRO TRIAL · ${entitlements.trial.daysRemaining}D LEFT`
      : 'FREE';
  const badgeBg = entitlements.isPaid
    ? '#10b981'
    : entitlements.isTrial
      ? entitlements.trial.isExpiringSoon
        ? '#f59e0b'
        : '#6366f1'
      : '#64748b';

  const safeCheckoutUrl = escapeHtml(checkoutUrl);

  const ctaHtml = entitlements.isPaid
    ? ''
    : entitlements.isTrial
      ? `<div class="cta ${entitlements.trial.isExpiringSoon ? 'cta-warn' : ''}">
          <div><strong>${
            entitlements.trial.isExpiringSoon
              ? `Your 14-Day Free Pro Trial ends in ${entitlements.trial.daysRemaining} day(s)`
              : `14-Day Free Pro Trial Active (${entitlements.trial.daysRemaining} days remaining · zero card required)`
          }</strong> — Keep the full 4-model FinOps matrix & SARIF 2.1.0 exports forever for <strong>${escapeHtml(PRO_PRICING_LABEL)}</strong>.</div>
          <a class="btn" href="${safeCheckoutUrl}">Unlock Lifetime Pro ($29)</a>
        </div>`
      : `<div class="cta">
          <div><strong>Unlock Lifetime Pro — ${escapeHtml(PRO_PRICING_LABEL)}</strong> · Full 4-model LLM context cost matrix (GPT-5, Claude Sonnet/Opus 4.5, Gemini 2.5 Pro) &amp; SARIF 2.1.0 security exports.</div>
          <a class="btn" href="${safeCheckoutUrl}">Unlock Lifetime Pro ($29)</a>
        </div>`;

  const modelRows = summary.aggregateCosts
    .map((c, idx) => {
      const locked = !isPro && idx > 0;
      return `<tr>
        <td><strong>${escapeHtml(c.label)}</strong><br><span class="muted">${escapeHtml(c.provider)}</span></td>
        <td>${locked ? '<span class="pill-lock">PRO</span>' : escapeHtml(formatUsd(c.costPerTurnUsd))}</td>
        <td>${locked ? '<span class="pill-lock">PRO</span>' : escapeHtml(formatUsd(c.costPer1kTurnsUsd))}</td>
        <td>${locked ? '<span class="pill-lock">PRO</span>' : escapeHtml(formatUsd(c.cachedCostPer1kTurnsUsd))}</td>
        <td><strong>${locked ? '<span class="pill-lock">PRO</span>' : escapeHtml(formatUsd(c.monthlyTeamCostUsd))}</strong></td>
        <td>${c.contextPercent}%</td>
      </tr>`;
    })
    .join('\n');

  const fileRows =
    summary.files.length === 0
      ? '<tr><td colspan="4" class="muted">No AI instruction files (AGENTS.md, CLAUDE.md, SKILL.md, .cursorrules, etc.) detected in workspace.</td></tr>'
      : summary.files
          .slice(0, entitlements.maxFreeFilesInBreakdown)
          .map((f) => {
            const sonnet = f.modelCosts.find((c) => c.modelId === 'claude-sonnet-4.5') ?? f.modelCosts[0];
            return `<tr>
              <td><code>${escapeHtml(path.basename(f.filePath))}</code><br><span class="muted">${escapeHtml(f.ruleKind)}</span></td>
              <td><strong>${f.estimatedTokens.toLocaleString()}</strong> tok</td>
              <td>${sonnet ? escapeHtml(formatUsd(sonnet.monthlyTeamCostUsd)) + '/mo' : '—'}</td>
              <td>${
                f.securityThreatCount > 0
                  ? `<span class="sev sev-critical">${f.securityThreatCount} THREAT${f.securityThreatCount > 1 ? 'S' : ''}</span>`
                  : '<span class="ok">CLEAN</span>'
              }</td>
            </tr>`;
          })
          .join('\n');

  const allFindings = [
    ...summary.files.flatMap((f) => f.findings),
    ...summary.workspaceFindings,
  ];

  const diagRows =
    allFindings.length === 0
      ? '<tr><td colspan="4" class="ok">All monitored AI instruction files passed security &amp; token budget checks with 0 findings.</td></tr>'
      : allFindings
          .map(
            (d) => `<tr>
              <td><span class="sev sev-${escapeHtml(d.severity)}">${escapeHtml(d.severity.toUpperCase())}</span></td>
              <td><code>${escapeHtml(d.ruleId)}</code></td>
              <td><code>${escapeHtml(path.basename(d.filePath))}:${d.span.line + 1}</code></td>
              <td>${escapeHtml(redactSecretsInText(d.message))}</td>
            </tr>`
          )
          .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; padding: 20px 24px; color: var(--vscode-foreground); background: var(--vscode-editor-background); }
  h1 { font-size: 20px; margin: 0 0 6px; display: flex; align-items: center; gap: 10px; }
  h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.04em; opacity: 0.85; margin: 22px 0 10px; }
  .badge { font-size: 11px; padding: 2px 8px; border-radius: 999px; font-weight: 600; background: ${badgeBg}; color: #fff; }
  .sub { opacity: 0.78; font-size: 12px; margin-bottom: 18px; }
  .sub a { color: var(--vscode-textLink-foreground); text-decoration: none; }
  .grid { display: grid; grid-template-columns: repeat(4, minmax(120px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .card { padding: 12px 14px; border-radius: 8px; border: 1px solid var(--vscode-panel-border); background: var(--vscode-sideBar-background); }
  .card .k { font-size: 11px; text-transform: uppercase; opacity: 0.7; }
  .card .v { font-size: 22px; font-weight: 700; margin-top: 4px; }
  .v-danger { color: #f87171; }
  .v-ok { color: #10b981; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 18px; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--vscode-panel-border); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; opacity: 0.75; }
  .muted { font-size: 11px; opacity: 0.7; }
  .sev { padding: 2px 6px; border-radius: 4px; font-size: 10px; font-weight: 700; white-space: nowrap; }
  .sev-critical { background: rgba(239,68,68,.22); color: #f87171; }
  .sev-high { background: rgba(249,115,22,.22); color: #fb923c; }
  .sev-medium { background: rgba(245,158,11,.22); color: #fbbf24; }
  .sev-info { background: rgba(59,130,246,.22); color: #60a5fa; }
  .pill-lock { font-size: 10px; padding: 2px 6px; border-radius: 4px; background: rgba(99,102,241,.2); color: #818cf8; font-weight: 700; }
  .ok { color: #10b981; font-weight: 600; }
  .cta { padding: 12px 16px; border-radius: 8px; border: 1px solid #6366f1; background: rgba(99,102,241,.1); display: flex; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 18px; }
  .cta-warn { border-color: #f59e0b; background: rgba(245,158,11,.12); }
  a.btn { background: #6366f1; color: #fff; text-decoration: none; padding: 8px 14px; border-radius: 6px; font-weight: 600; font-size: 12px; white-space: nowrap; }
</style>
</head>
<body>
  <h1>AgentRules Guard — Security &amp; Token Budget Dashboard <span class="badge">${badgeText}</span></h1>
  <div class="sub">100% Local Static Analysis · Built by <a href="${escapeHtml(PRODUCT_PORTAL_URL)}">Webin Studio</a> · Scanned ${summary.files.length} rule file(s) at ${escapeHtml(summary.scannedAt)}</div>
  ${ctaHtml}
  <div class="grid">
    <div class="card"><div class="k">Security Threats</div><div class="v ${summary.totalSecurityThreats > 0 ? 'v-danger' : 'v-ok'}">${summary.totalSecurityThreats}</div></div>
    <div class="card"><div class="k">Always-Loaded Tokens</div><div class="v">${summary.totalTokens.toLocaleString()}</div></div>
    <div class="card"><div class="k">Monitored Rule Files</div><div class="v">${summary.files.length}</div></div>
    <div class="card"><div class="k">Severity Split</div><div class="v">${summary.criticalCount}C / ${summary.highCount}H / ${summary.mediumCount}M</div></div>
  </div>

  <h2>Always-Loaded Context Cost Matrix (Per Turn &amp; Monthly Team)</h2>
  <table>
    <thead><tr><th>Model</th><th>Cost / Turn</th><th>Cost / 1K Turns</th><th>Cached / 1K</th><th>Monthly Team</th><th>Context %</th></tr></thead>
    <tbody>${modelRows}</tbody>
  </table>

  <h2>Per-File Token Budget &amp; Threat Breakdown</h2>
  <table>
    <thead><tr><th>Rule File</th><th>Always-Loaded Tokens</th><th>Est. Sonnet 4.5 / Mo</th><th>Security Status</th></tr></thead>
    <tbody>${fileRows}</tbody>
  </table>

  <h2>Security &amp; FinOps Diagnostics (ARG-001 .. ARG-008)</h2>
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding</th></tr></thead>
    <tbody>${diagRows}</tbody>
  </table>
</body>
</html>`;
}
