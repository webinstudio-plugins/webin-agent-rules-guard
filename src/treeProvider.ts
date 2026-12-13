import * as path from 'path';
import * as vscode from 'vscode';
import { getProEntitlements, PRO_PRICING_LABEL } from './license';
import { formatCompactTokens, formatUsd } from './tokenEstimator';
import { FileAuditResult, LicenseState, ProEntitlements, WorkspaceAuditSummary } from './types';

export class RulesTreeItem extends vscode.TreeItem {
  public readonly children: RulesTreeItem[];

  constructor(
    label: string,
    collapsibleState: vscode.TreeItemCollapsibleState,
    options?: {
      description?: string;
      tooltip?: string;
      iconId?: string;
      command?: vscode.Command;
      children?: RulesTreeItem[];
    }
  ) {
    super(label, collapsibleState);
    this.description = options?.description;
    this.tooltip = options?.tooltip ?? label;
    if (options?.iconId) {
      this.iconPath = new vscode.ThemeIcon(options.iconId);
    }
    if (options?.command) {
      this.command = options.command;
    }
    this.children = options?.children ?? [];
  }
}

export class AgentRulesTreeProvider implements vscode.TreeDataProvider<RulesTreeItem> {
  private readonly _onDidChangeTreeData = new vscode.EventEmitter<RulesTreeItem | undefined | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  private summary: WorkspaceAuditSummary | undefined;
  private licenseState: LicenseState = { tier: 'free', status: 'inactive' };
  private entitlements: ProEntitlements = getProEntitlements(this.licenseState);
  private defaultModelId = 'claude-sonnet-4.5';

  update(
    summary: WorkspaceAuditSummary,
    licenseState: LicenseState,
    defaultModelId: string,
    entitlements?: ProEntitlements
  ): void {
    this.summary = summary;
    this.licenseState = licenseState;
    this.entitlements = entitlements ?? getProEntitlements(licenseState);
    this.defaultModelId = defaultModelId;
    this._onDidChangeTreeData.fire();
  }

  getTreeItem(element: RulesTreeItem): vscode.TreeItem {
    return element;
  }

  getChildren(element?: RulesTreeItem): RulesTreeItem[] {
    if (element) {
      return element.children;
    }

    const ent = this.entitlements;
    const items: RulesTreeItem[] = [];

    // 1. Plan / Trial / License node
    if (ent.isPaid) {
      const statusLabel =
        this.licenseState.status === 'grace_offline'
          ? 'Lifetime Pro (Offline Grace)'
          : 'Lifetime Pro Active';
      items.push(
        new RulesTreeItem(statusLabel, vscode.TreeItemCollapsibleState.None, {
          description: this.licenseState.variantName ?? 'All features unlocked',
          iconId: 'verified-filled',
          tooltip: `Licensed to ${this.licenseState.customerEmail ?? 'Webin Studio Pro User'}`,
          command: {
            command: 'webinAgentRulesGuard.openDashboard',
            title: 'Open Token & Cost Dashboard',
          },
        })
      );
    } else if (ent.isTrial) {
      const days = ent.trial.daysRemaining;
      const dayLabel = days === 1 ? '1d left' : `${days}d left`;
      items.push(
        new RulesTreeItem(`Pro Trial (${dayLabel})`, vscode.TreeItemCollapsibleState.None, {
          description: 'Unlock Lifetime Pro ($29)',
          iconId: ent.trial.isExpiringSoon ? 'warning' : 'star-full',
          tooltip: `14-Day Free Pro Trial active (zero card required). Click to unlock ${PRO_PRICING_LABEL} via Polar.sh.`,
          command: {
            command: 'webinAgentRulesGuard.upgradeToPro',
            title: 'Unlock Lifetime Pro ($29)',
          },
        })
      );
    } else {
      items.push(
        new RulesTreeItem('Free Plan — Unlock Lifetime Pro', vscode.TreeItemCollapsibleState.None, {
          description: '$29 one-time (no subscription)',
          iconId: 'key',
          tooltip: `Unlock Lifetime Pro — ${PRO_PRICING_LABEL} via Polar.sh, or enter your license key.`,
          command: {
            command: 'webinAgentRulesGuard.manageLicense',
            title: 'Activate / Manage Pro License',
          },
        })
      );
    }

    if (!this.summary || this.summary.files.length === 0) {
      items.push(
        new RulesTreeItem('No AI rule files detected', vscode.TreeItemCollapsibleState.None, {
          description: 'AGENTS.md, CLAUDE.md, .cursorrules…',
          iconId: 'info',
          command: {
            command: 'webinAgentRulesGuard.auditWorkspace',
            title: 'Audit Workspace',
          },
        })
      );
      return items;
    }

    // 2. Security & Token Budget Summary
    const selectedCost =
      this.summary.aggregateCosts.find((c) => c.modelId === this.defaultModelId) ??
      this.summary.aggregateCosts[0];

    const summaryChildren: RulesTreeItem[] = [
      new RulesTreeItem('Security Threats', vscode.TreeItemCollapsibleState.None, {
        description:
          this.summary.totalSecurityThreats > 0
            ? `${this.summary.totalSecurityThreats} threat(s) (${this.summary.criticalCount}C / ${this.summary.highCount}H)`
            : '0 threats (Clean)',
        iconId:
          this.summary.criticalCount > 0
            ? 'error'
            : this.summary.totalSecurityThreats > 0
              ? 'warning'
              : 'pass',
      }),
      new RulesTreeItem('Always-Loaded Context', vscode.TreeItemCollapsibleState.None, {
        description: `${this.summary.totalTokens.toLocaleString()} tokens / turn`,
        iconId: 'dashboard',
      }),
    ];

    if (selectedCost) {
      summaryChildren.push(
        new RulesTreeItem(`Est. Tax (${selectedCost.label})`, vscode.TreeItemCollapsibleState.None, {
          description: `${formatUsd(selectedCost.monthlyTeamCostUsd)}/mo · ${formatUsd(selectedCost.costPer1kTurnsUsd)}/1K`,
          iconId: 'credit-card',
          command: {
            command: 'webinAgentRulesGuard.openDashboard',
            title: 'Open Token & Cost Dashboard',
          },
        })
      );
    }

    items.push(
      new RulesTreeItem('Workspace Security & FinOps', vscode.TreeItemCollapsibleState.Expanded, {
        description: `${this.summary.files.length} file(s)`,
        iconId: 'shield',
        children: summaryChildren,
      })
    );

    // 3. Multi-Model Context Cost Matrix
    const costChildren: RulesTreeItem[] = [];
    if (ent.multiModelMatrix) {
      for (const c of this.summary.aggregateCosts) {
        costChildren.push(
          new RulesTreeItem(c.label, vscode.TreeItemCollapsibleState.None, {
            description: `${formatUsd(c.monthlyTeamCostUsd)}/mo · ${formatUsd(c.costPer1kTurnsUsd)}/1K`,
            tooltip: `${c.provider} ${c.label}: ${formatUsd(c.costPerTurnUsd)}/turn (${c.contextPercent}% of context window)`,
            iconId: 'graph-line',
          })
        );
      }
    } else {
      if (selectedCost) {
        costChildren.push(
          new RulesTreeItem(selectedCost.label, vscode.TreeItemCollapsibleState.None, {
            description: `${formatUsd(selectedCost.monthlyTeamCostUsd)}/mo`,
            iconId: 'graph-line',
          })
        );
      }
      costChildren.push(
        new RulesTreeItem('Unlock GPT-5, Claude Opus & Gemini Matrix', vscode.TreeItemCollapsibleState.None, {
          description: '$29 Lifetime Pro',
          iconId: 'lock',
          command: {
            command: 'webinAgentRulesGuard.upgradeToPro',
            title: 'Unlock Lifetime Pro ($29)',
          },
        })
      );
    }

    items.push(
      new RulesTreeItem('Model Context Tax Matrix', vscode.TreeItemCollapsibleState.Expanded, {
        description: ent.multiModelMatrix ? `${this.summary.aggregateCosts.length} models` : '1 / 4 models',
        iconId: 'pulse',
        children: costChildren,
      })
    );

    // 4. Monitored Rule Files
    const fileItems = this.summary.files.map((file) => this.buildFileNode(file));
    items.push(
      new RulesTreeItem('Monitored Rule Files', vscode.TreeItemCollapsibleState.Expanded, {
        description: `${fileItems.length}`,
        iconId: 'files',
        children: fileItems,
      })
    );

    return items;
  }

  private buildFileNode(file: FileAuditResult): RulesTreeItem {
    const children: RulesTreeItem[] = file.findings.slice(0, 25).map((f) => {
      const iconId =
        f.severity === 'critical'
          ? 'error'
          : f.severity === 'high' || f.severity === 'medium'
            ? 'warning'
            : 'info';
      return new RulesTreeItem(`${f.ruleId}: ${f.matchedPreview || f.message}`, vscode.TreeItemCollapsibleState.None, {
        description: `L${f.span.line + 1}`,
        tooltip: f.message,
        iconId,
        command: {
          command: 'vscode.open',
          title: 'Jump to finding',
          arguments: [
            vscode.Uri.file(file.filePath),
            {
              selection: new vscode.Range(
                f.span.line,
                f.span.character,
                f.span.endLine,
                f.span.endCharacter
              ),
            },
          ],
        },
      });
    });

    if (children.length === 0) {
      children.push(
        new RulesTreeItem('0 security threats · Open file', vscode.TreeItemCollapsibleState.None, {
          iconId: 'pass',
          command: {
            command: 'vscode.open',
            title: 'Open rule file',
            arguments: [vscode.Uri.file(file.filePath)],
          },
        })
      );
    }

    const badge =
      file.securityThreatCount > 0
        ? `${file.securityThreatCount} threat${file.securityThreatCount > 1 ? 's' : ''}`
        : 'Clean';

    return new RulesTreeItem(
      path.basename(file.filePath),
      file.securityThreatCount > 0
        ? vscode.TreeItemCollapsibleState.Expanded
        : vscode.TreeItemCollapsibleState.Collapsed,
      {
        description: `${formatCompactTokens(file.estimatedTokens)} · ${badge}`,
        tooltip: `${file.filePath} (${file.ruleKind})`,
        iconId:
          file.criticalCount > 0
            ? 'error'
            : file.securityThreatCount > 0
              ? 'warning'
              : 'markdown',
        children,
      }
    );
  }
}
