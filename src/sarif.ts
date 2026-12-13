import { normalizePath } from './detector';
import { redactSecretsInText, RULE_DEFINITIONS } from './scanner';
import { RuleFinding, Severity, WorkspaceAuditSummary } from './types';

function toSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    default:
      return 'note';
  }
}

function toRelativeArtifactUri(filePath: string, workspaceRoot?: string): string {
  const normFile = normalizePath(filePath);
  if (workspaceRoot) {
    const normRoot = normalizePath(workspaceRoot).replace(/\/+$/, '');
    if (normFile.toLowerCase().startsWith(`${normRoot.toLowerCase()}/`)) {
      return normFile.slice(normRoot.length + 1);
    }
  }
  return normFile;
}

export interface SarifOptions {
  workspaceRoot?: string;
  toolVersion?: string;
}

/**
 * Generates a standards-compliant SARIF 2.1.0 JSON report for GitHub Code Scanning, CI gates, and SOC 2 audits.
 * Guarantees all credential matches remain strictly redacted.
 */
export function buildSarifReport(
  summary: WorkspaceAuditSummary,
  options: SarifOptions = {}
): string {
  const toolVersion = options.toolVersion ?? '1.1.0';
  const allFindings: RuleFinding[] = [
    ...summary.files.flatMap((f) => f.findings),
    ...summary.workspaceFindings,
  ];

  const rules = RULE_DEFINITIONS.map((rule) => ({
    id: rule.code,
    name: rule.name,
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.shortDescription },
    helpUri: rule.helpUri,
    defaultConfiguration: {
      level: toSarifLevel(rule.defaultSeverity),
    },
    properties: {
      category: rule.category,
      severity: rule.defaultSeverity,
    },
  }));

  const results = allFindings.map((finding) => {
    const safeMessage = redactSecretsInText(finding.message);
    const safePreview = redactSecretsInText(finding.matchedPreview);
    return {
      ruleId: finding.ruleId,
      level: toSarifLevel(finding.severity),
      message: {
        text: safeMessage,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: toRelativeArtifactUri(finding.filePath, options.workspaceRoot),
            },
            region: {
              startLine: finding.span.line + 1,
              startColumn: finding.span.character + 1,
              endLine: finding.span.endLine + 1,
              endColumn: Math.max(finding.span.endCharacter + 1, finding.span.character + 1),
            },
          },
        },
      ],
      properties: {
        severity: finding.severity,
        category: finding.category,
        preview: safePreview,
      },
    };
  });

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AgentRules Guard (Webin Studio)',
            version: toolVersion,
            informationUri: 'https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard',
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: summary.scannedAt,
          },
        ],
        results,
        properties: {
          scannedFiles: summary.files.length,
          totalTokens: summary.totalTokens,
          totalSecurityThreats: summary.totalSecurityThreats,
          aggregateMonthlyCostsUsd: Object.fromEntries(
            summary.aggregateCosts.map((c) => [c.modelId, Number(c.monthlyTeamCostUsd.toFixed(4))])
          ),
        },
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
