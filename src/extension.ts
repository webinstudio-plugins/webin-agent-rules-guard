import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';
import { renderDashboardHtml } from './dashboardHtml';
import {
  isTargetRuleFile,
  KNOWN_WORKSPACE_RULE_PATHS,
  WORKSPACE_AGENTS_DIR_GLOB,
  WORKSPACE_COPILOT_GLOB,
  WORKSPACE_CURSOR_RULES_GLOB,
  WORKSPACE_EXCLUDE_GLOB,
  WORKSPACE_RULE_GLOB,
} from './detector';
import {
  DAY_MS,
  POLAR_CHECKOUT_URL,
  PolarLicenseClient,
  PRO_PRICING_LABEL,
  resolveCheckoutUrl,
} from './license';
import { buildSarifReport } from './sarif';
import {
  auditWorkspaceRuleFiles,
  DEFAULT_FILE_TOKEN_THRESHOLD,
  DEFAULT_WORKSPACE_TOKEN_THRESHOLD,
  stripInvisibleUnicode,
} from './scanner';
import { formatStatusBarMetric, formatUsd } from './tokenEstimator';
import { AgentRulesTreeProvider } from './treeProvider';
import { LicenseState, ProEntitlements, RuleFinding, WorkspaceAuditSummary } from './types';

const LICENSE_STORAGE_KEY = 'webinAgentRulesGuard.licenseState.v1';
const TRIAL_STARTED_STORAGE_KEY = 'webinAgentRulesGuard.trialStartedAt.v1';
const LAST_TRIAL_PROMPT_STORAGE_KEY = 'webinAgentRulesGuard.lastTrialPromptAt.v1';

function toVsCodeSeverity(severity: RuleFinding['severity']): vscode.DiagnosticSeverity {
  switch (severity) {
    case 'critical':
      return vscode.DiagnosticSeverity.Error;
    case 'high':
    case 'medium':
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

class AgentRulesQuickFixProvider implements vscode.CodeActionProvider {
  private readonly findingsByUri = new Map<string, RuleFinding[]>();

  setFindings(uriKey: string, items: RuleFinding[]): void {
    this.findingsByUri.set(uriKey, items);
  }

  provideCodeActions(
    document: vscode.TextDocument,
    range: vscode.Range
  ): vscode.CodeAction[] {
    const items = this.findingsByUri.get(document.uri.toString()) ?? [];
    if (items.length === 0) {
      return [];
    }

    const actions: vscode.CodeAction[] = [];
    let hasIntersectingInvisible = false;

    for (const item of items) {
      if (!item.quickFix) {
        continue;
      }
      const itemRange = new vscode.Range(
        item.span.line,
        item.span.character,
        item.span.endLine,
        item.span.endCharacter
      );
      if (!itemRange.intersection(range)) {
        continue;
      }

      if (item.ruleId === 'ARG-001') {
        hasIntersectingInvisible = true;
      }

      const action = new vscode.CodeAction(item.quickFix.title, vscode.CodeActionKind.QuickFix);
      const edit = new vscode.WorkspaceEdit();
      edit.replace(document.uri, itemRange, item.quickFix.replacement);
      action.edit = edit;
      action.isPreferred = true;
      actions.push(action);
    }

    const invisibleFindings = items.filter((i) => i.ruleId === 'ARG-001');
    if (hasIntersectingInvisible && invisibleFindings.length > 1) {
      const fullText = document.getText();
      const cleaned = stripInvisibleUnicode(fullText);
      if (cleaned !== fullText) {
        const stripAll = new vscode.CodeAction(
          `AgentRules: Strip all ${invisibleFindings.length} invisible Unicode sequences in file`,
          vscode.CodeActionKind.QuickFix
        );
        const fullRange = new vscode.Range(
          document.positionAt(0),
          document.positionAt(fullText.length)
        );
        const edit = new vscode.WorkspaceEdit();
        edit.replace(document.uri, fullRange, cleaned);
        stripAll.edit = edit;
        actions.push(stripAll);
      }
    }

    return actions;
  }
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  const diagnosticCollection = vscode.languages.createDiagnosticCollection('webin-agent-rules-guard');
  const quickFixProvider = new AgentRulesQuickFixProvider();
  const treeProvider = new AgentRulesTreeProvider();
  const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 99);
  statusBarItem.command = 'webinAgentRulesGuard.openDashboard';

  const licenseClient = new PolarLicenseClient({
    storage: {
      get: () => context.globalState.get<LicenseState>(LICENSE_STORAGE_KEY),
      set: async (state) => {
        await context.globalState.update(LICENSE_STORAGE_KEY, state);
      },
    },
    trialStorage: {
      get: () => context.globalState.get<number>(TRIAL_STARTED_STORAGE_KEY),
      set: async (startedAtMs) => {
        await context.globalState.update(TRIAL_STARTED_STORAGE_KEY, startedAtMs);
      },
    },
  });

  // Automatically start zero-card 14-day Pro trial on first activation
  await licenseClient.ensureAutoTrial();

  // Re-validate stored Polar license asynchronously without blocking activation
  void licenseClient.validateStored().then(() => runAudit());

  let latestSummary: WorkspaceAuditSummary | undefined;
  let editDebounceTimer: ReturnType<typeof setTimeout> | undefined;

  function getConfiguredCheckoutUrl(): string {
    const configured = vscode.workspace
      .getConfiguration('webinAgentRulesGuard')
      .get<string>('checkoutUrl', POLAR_CHECKOUT_URL);
    return resolveCheckoutUrl(configured);
  }

  async function openPolarCheckout(): Promise<void> {
    await vscode.env.openExternal(vscode.Uri.parse(getConfiguredCheckoutUrl()));
  }

  async function promptUpgradeNotification(message: string): Promise<void> {
    const choice = await vscode.window.showInformationMessage(
      message,
      'Unlock Lifetime Pro ($29)',
      'Enter License Key'
    );
    if (choice === 'Unlock Lifetime Pro ($29)') {
      await openPolarCheckout();
    } else if (choice === 'Enter License Key') {
      await promptActivateLicenseKey();
    }
  }

  async function promptActivateLicenseKey(): Promise<void> {
    const key = await vscode.window.showInputBox({
      prompt: 'Enter your AgentRules Guard Lifetime Pro License Key (from your Polar.sh receipt)',
      placeHolder: 'WEBIN_ARG_XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX',
      ignoreFocusOut: true,
    });
    if (!key) {
      return;
    }
    const instanceName = `VSCode-${os.hostname()}`;
    const result = await licenseClient.activate(key, instanceName);
    if (result.ok) {
      vscode.window.showInformationMessage(result.message);
      await runAudit();
    } else {
      vscode.window.showErrorMessage(result.message);
    }
  }

  async function maybeNotifyTrialOnProAction(
    ent: ProEntitlements,
    options: { forceWhenExpired: boolean; expiredMessage: string }
  ): Promise<void> {
    if (ent.isPaid) {
      return;
    }

    const nowMs = Date.now();
    const lastPromptAt = context.globalState.get<number>(LAST_TRIAL_PROMPT_STORAGE_KEY) ?? 0;
    const withinCooldown = nowMs - lastPromptAt < DAY_MS;

    if (ent.isTrial && ent.trial.isExpiringSoon) {
      if (withinCooldown) {
        return;
      }
      await context.globalState.update(LAST_TRIAL_PROMPT_STORAGE_KEY, nowMs);
      const dayText = ent.trial.daysRemaining === 1 ? '1 day' : `${ent.trial.daysRemaining} days`;
      await promptUpgradeNotification(
        `Your AgentRules Guard Pro trial ends in ${dayText}. Lock in ${PRO_PRICING_LABEL}.`
      );
      return;
    }

    if (!ent.isTrial && ent.trial.status === 'expired') {
      if (!options.forceWhenExpired && withinCooldown) {
        return;
      }
      await context.globalState.update(LAST_TRIAL_PROMPT_STORAGE_KEY, nowMs);
      await promptUpgradeNotification(options.expiredMessage);
    }
  }

  async function runAudit(): Promise<WorkspaceAuditSummary> {
    const cfg = vscode.workspace.getConfiguration('webinAgentRulesGuard');
    const defaultModel = cfg.get<string>('defaultModel', 'claude-sonnet-4.5');
    const turnsPerDay = cfg.get<number>('turnsPerDay', 60);
    const teamSize = cfg.get<number>('teamSize', 1);
    const fileTokenThreshold = cfg.get<number>('fileTokenThreshold', DEFAULT_FILE_TOKEN_THRESHOLD);
    const workspaceTokenThreshold = cfg.get<number>(
      'workspaceTokenThreshold',
      DEFAULT_WORKSPACE_TOKEN_THRESHOLD
    );

    const [licenseState, entitlements] = await Promise.all([
      licenseClient.getState(),
      licenseClient.getEntitlements(),
    ]);

    const workspaceFolders = vscode.workspace.workspaceFolders ?? [];
    const discoveredMap = new Map<string, string>();
    const openDocsByPath = new Map<string, vscode.TextDocument>();

    for (const doc of vscode.workspace.textDocuments) {
      if (doc.uri.scheme === 'file') {
        openDocsByPath.set(doc.uri.fsPath, doc);
      }
    }

    const addFilePath = (fsPath: string) => {
      if (discoveredMap.has(fsPath) || !isTargetRuleFile(fsPath)) {
        return;
      }
      const openDoc = openDocsByPath.get(fsPath);
      if (openDoc) {
        discoveredMap.set(fsPath, openDoc.getText());
        return;
      }
      try {
        if (fs.existsSync(fsPath) && fs.statSync(fsPath).isFile()) {
          discoveredMap.set(fsPath, fs.readFileSync(fsPath, 'utf8'));
        }
      } catch {
        // Ignore unreadable files
      }
    };

    // 1. O(1) direct check of root-level well-known rule paths
    for (const folder of workspaceFolders) {
      const rootPath = folder.uri.fsPath;
      for (const relPath of KNOWN_WORKSPACE_RULE_PATHS) {
        addFilePath(path.join(rootPath, relPath));
      }
    }

    // 2. Bounded workspace discovery across all supported rule patterns
    const [ruleUris, cursorMdcUris, copilotUris, agentsDirUris] = await Promise.all([
      vscode.workspace.findFiles(WORKSPACE_RULE_GLOB, WORKSPACE_EXCLUDE_GLOB, 80),
      vscode.workspace.findFiles(WORKSPACE_CURSOR_RULES_GLOB, WORKSPACE_EXCLUDE_GLOB, 50),
      vscode.workspace.findFiles(WORKSPACE_COPILOT_GLOB, WORKSPACE_EXCLUDE_GLOB, 20),
      vscode.workspace.findFiles(WORKSPACE_AGENTS_DIR_GLOB, WORKSPACE_EXCLUDE_GLOB, 80),
    ]);

    for (const uri of [...ruleUris, ...cursorMdcUris, ...copilotUris, ...agentsDirUris]) {
      addFilePath(uri.fsPath);
    }

    // 3. Always include open/active target rule documents (even outside workspace)
    const activeDoc = vscode.window.activeTextEditor?.document;
    if (activeDoc && activeDoc.uri.scheme === 'file' && isTargetRuleFile(activeDoc.uri.fsPath)) {
      discoveredMap.set(activeDoc.uri.fsPath, activeDoc.getText());
    }
    for (const doc of vscode.workspace.textDocuments) {
      if (doc.uri.scheme === 'file' && isTargetRuleFile(doc.uri.fsPath)) {
        discoveredMap.set(doc.uri.fsPath, doc.getText());
      }
    }

    const inputFiles = Array.from(discoveredMap.entries()).map(([filePath, content]) => ({
      filePath,
      content,
    }));

    const summary = auditWorkspaceRuleFiles(inputFiles, {
      fileTokenThreshold,
      workspaceTokenThreshold,
      costOptions: { turnsPerDay, teamSize },
    });

    latestSummary = summary;
    diagnosticCollection.clear();

    const byFile = new Map<string, RuleFinding[]>();
    for (const f of summary.files) {
      byFile.set(f.filePath, [...f.findings]);
    }
    for (const wf of summary.workspaceFindings) {
      const existing = byFile.get(wf.filePath) ?? [];
      existing.push(wf);
      byFile.set(wf.filePath, existing);
    }

    for (const [filePath, findings] of byFile.entries()) {
      const uri = vscode.Uri.file(filePath);
      quickFixProvider.setFindings(uri.toString(), findings);

      const vsDiags = findings.map((f) => {
        const range = new vscode.Range(
          f.span.line,
          f.span.character,
          f.span.endLine,
          f.span.endCharacter
        );
        const diag = new vscode.Diagnostic(range, f.message, toVsCodeSeverity(f.severity));
        diag.code = f.ruleId;
        diag.source = 'AgentRules Guard';
        return diag;
      });
      diagnosticCollection.set(uri, vsDiags);
    }

    treeProvider.update(summary, licenseState, defaultModel, entitlements);

    if (summary.files.length > 0) {
      const modelCost =
        summary.aggregateCosts.find((c) => c.modelId === defaultModel) ?? summary.aggregateCosts[0];
      const planLabel = entitlements.isPaid
        ? 'Lifetime Pro'
        : entitlements.isTrial
          ? `Pro Trial (${entitlements.trial.daysRemaining}d left)`
          : 'Free';

      statusBarItem.text = formatStatusBarMetric(summary);
      statusBarItem.backgroundColor =
        summary.totalSecurityThreats > 0
          ? new vscode.ThemeColor('statusBarItem.warningBackground')
          : undefined;
      const costLine = modelCost
        ? `\nEst. ${modelCost.label}: ${formatUsd(modelCost.monthlyTeamCostUsd)}/mo (${formatUsd(modelCost.costPerTurnUsd)}/turn)`
        : '';
      statusBarItem.tooltip =
        `AgentRules Guard (${planLabel})\n` +
        `Files: ${summary.files.length} · Threats: ${summary.totalSecurityThreats} · Tokens: ${summary.totalTokens.toLocaleString()}` +
        `${costLine}\nClick to open Token & Cost Dashboard`;
      statusBarItem.show();
    } else {
      statusBarItem.hide();
    }

    return summary;
  }

  function scheduleAudit(delayMs = 250): void {
    if (editDebounceTimer) {
      clearTimeout(editDebounceTimer);
    }
    editDebounceTimer = setTimeout(() => {
      editDebounceTimer = undefined;
      void runAudit();
    }, delayMs);
  }

  context.subscriptions.push(
    diagnosticCollection,
    statusBarItem,
    {
      dispose: () => {
        if (editDebounceTimer) {
          clearTimeout(editDebounceTimer);
        }
      },
    },
    vscode.window.registerTreeDataProvider('webinAgentRulesGuardView', treeProvider),
    vscode.languages.registerCodeActionsProvider({ scheme: 'file' }, quickFixProvider, {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    }),
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor && editor.document.uri.scheme === 'file' && isTargetRuleFile(editor.document.uri.fsPath)) {
        void runAudit();
      }
    }),
    vscode.workspace.onDidChangeWorkspaceFolders(() => {
      void runAudit();
    }),
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (event.affectsConfiguration('webinAgentRulesGuard')) {
        void runAudit();
      }
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (doc.uri.scheme === 'file' && isTargetRuleFile(doc.uri.fsPath)) {
        void runAudit();
      }
    }),
    vscode.workspace.onDidChangeTextDocument((event) => {
      if (event.document.uri.scheme === 'file' && isTargetRuleFile(event.document.uri.fsPath)) {
        scheduleAudit(250);
      }
    }),
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (doc.uri.scheme === 'file' && isTargetRuleFile(doc.uri.fsPath)) {
        void runAudit();
      }
    }),
    vscode.commands.registerCommand('webinAgentRulesGuard.auditWorkspace', async () => {
      const summary = await runAudit();
      vscode.window.showInformationMessage(
        `AgentRules Guard audited ${summary.files.length} rule file(s): ${summary.totalSecurityThreats} security threat(s), ${summary.totalTokens.toLocaleString()} always-loaded tokens.`
      );
    }),
    vscode.commands.registerCommand('webinAgentRulesGuard.openDashboard', async () => {
      const summary = latestSummary ?? (await runAudit());
      const ent = await licenseClient.getEntitlements();
      const checkoutUrl = getConfiguredCheckoutUrl();

      const panel = vscode.window.createWebviewPanel(
        'webinAgentRulesGuardDashboard',
        'AgentRules Guard: Security & Token Dashboard',
        vscode.ViewColumn.Beside,
        { enableScripts: false }
      );
      panel.webview.html = renderDashboardHtml(summary, ent, checkoutUrl);

      void maybeNotifyTrialOnProAction(ent, {
        forceWhenExpired: false,
        expiredMessage: `Your 14-day Pro trial has ended. Unlock the full 4-model context cost matrix & SARIF 2.1.0 exports for ${PRO_PRICING_LABEL}.`,
      });
    }),
    vscode.commands.registerCommand('webinAgentRulesGuard.exportSarif', async () => {
      const ent = await licenseClient.getEntitlements();
      if (!ent.sarifExport) {
        await maybeNotifyTrialOnProAction(ent, {
          forceWhenExpired: true,
          expiredMessage: `Exporting SARIF 2.1.0 security reports requires AgentRules Guard Lifetime Pro — ${PRO_PRICING_LABEL}.`,
        });
        if (ent.trial.status === 'not_started') {
          await promptUpgradeNotification(
            `Exporting SARIF 2.1.0 security reports requires AgentRules Guard Lifetime Pro — ${PRO_PRICING_LABEL}.`
          );
        }
        return;
      }

      const summary = latestSummary ?? (await runAudit());
      const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
      const sarifJson = buildSarifReport(summary, { workspaceRoot, toolVersion: '1.1.0' });
      const doc = await vscode.workspace.openTextDocument({
        content: sarifJson,
        language: 'json',
      });
      await vscode.window.showTextDocument(doc);

      if (ent.isTrial && ent.trial.isExpiringSoon) {
        void maybeNotifyTrialOnProAction(ent, {
          forceWhenExpired: false,
          expiredMessage: `Your 14-day Pro trial has ended. Unlock Lifetime Pro for ${PRO_PRICING_LABEL}.`,
        });
      }
    }),
    vscode.commands.registerCommand('webinAgentRulesGuard.manageLicense', async () => {
      const [state, ent] = await Promise.all([
        licenseClient.getState(),
        licenseClient.getEntitlements(),
      ]);

      const statusSummary = ent.isPaid
        ? `Lifetime Pro Active (${state.customerEmail ?? state.variantName ?? 'Polar.sh'})`
        : ent.isTrial
          ? `14-Day Free Pro Trial (${ent.trial.daysRemaining}d remaining · zero card required)`
          : 'Free Plan (14-day trial expired)';

      const pickItems: Array<{ label: string; description: string; id: string }> = [
        {
          label: '$(key) Activate Polar.sh License Key',
          description: 'Enter your WEBIN_ARG_... lifetime Pro key',
          id: 'activate',
        },
        {
          label: '$(rocket) Unlock Lifetime Pro ($29 one-time)',
          description: 'Buy via Polar.sh (no subscription)',
          id: 'upgrade',
        },
        {
          label: '$(sync) Re-validate Stored License / Check Status',
          description: statusSummary,
          id: 'status',
        },
      ];

      if (ent.isPaid) {
        pickItems.push({
          label: '$(trash) Deactivate License on This Device',
          description: 'Remove local Polar.sh license state',
          id: 'deactivate',
        });
      }

      const selected = await vscode.window.showQuickPick(pickItems, {
        title: `AgentRules Guard License — ${statusSummary}`,
        placeHolder: 'Choose a license action',
      });

      if (!selected) {
        return;
      }

      if (selected.id === 'activate') {
        await promptActivateLicenseKey();
      } else if (selected.id === 'upgrade') {
        await openPolarCheckout();
      } else if (selected.id === 'status') {
        if (state.licenseKey) {
          const res = await licenseClient.validateStored();
          vscode.window.showInformationMessage(res.message);
          await runAudit();
        } else {
          vscode.window.showInformationMessage(`Current plan: ${statusSummary}`);
        }
      } else if (selected.id === 'deactivate') {
        const res = await licenseClient.deactivate();
        vscode.window.showInformationMessage(res.message);
        await runAudit();
      }
    }),
    vscode.commands.registerCommand('webinAgentRulesGuard.upgradeToPro', async () => {
      await openPolarCheckout();
    })
  );

  await runAudit();
}

export function deactivate(): void {
  // Disposables cleaned up via context.subscriptions
}
