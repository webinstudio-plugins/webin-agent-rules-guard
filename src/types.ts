export type RuleCode =
  | 'ARG-001'
  | 'ARG-002'
  | 'ARG-003'
  | 'ARG-004'
  | 'ARG-005'
  | 'ARG-006'
  | 'ARG-007'
  | 'ARG-008';

export type Severity = 'critical' | 'high' | 'medium' | 'info';

export type QuickFixKind =
  | 'strip_invisible_unicode'
  | 'redact_secret'
  | 'upgrade_https';

export interface DiagnosticSpan {
  /** 0-based start line */
  line: number;
  /** 0-based UTF-16 start character offset on start line */
  character: number;
  /** 0-based end line */
  endLine: number;
  /** 0-based UTF-16 end character offset on end line */
  endCharacter: number;
  /** 0-based UTF-16 start offset in full document text */
  startOffset: number;
  /** 0-based UTF-16 end offset in full document text */
  endOffset: number;
}

export interface RuleQuickFix {
  kind: QuickFixKind;
  title: string;
  replacement: string;
}

export interface RuleDefinition {
  code: RuleCode;
  name: string;
  title: string;
  shortDescription: string;
  defaultSeverity: Severity;
  category: 'security' | 'finops';
  helpUri: string;
}

export interface RuleFinding {
  ruleId: RuleCode;
  severity: Severity;
  category: 'security' | 'finops';
  filePath: string;
  message: string;
  /** Always sanitized/redacted; never contains raw credentials or raw invisible control chars */
  matchedPreview: string;
  span: DiagnosticSpan;
  quickFix?: RuleQuickFix;
}

export interface ModelPricing {
  id: 'claude-sonnet-4.5' | 'claude-opus-4.5' | 'gpt-5' | 'gemini-2.5-pro';
  label: string;
  provider: string;
  inputPerMillionUsd: number;
  cachedInputPerMillionUsd: number;
  contextWindow: number;
}

export interface ModelCostEstimate {
  modelId: ModelPricing['id'];
  label: string;
  provider: string;
  tokens: number;
  costPerTurnUsd: number;
  costPer1kTurnsUsd: number;
  cachedCostPer1kTurnsUsd: number;
  monthlyTeamCostUsd: number;
  contextPercent: number;
}

export interface CostProjectionOptions {
  turnsPerDay?: number;
  workdaysPerMonth?: number;
  teamSize?: number;
}

export interface AuditOptions {
  fileTokenThreshold?: number;
  workspaceTokenThreshold?: number;
  costOptions?: CostProjectionOptions;
}

export interface FileAuditResult {
  filePath: string;
  ruleKind: string;
  lineCount: number;
  byteLength: number;
  estimatedTokens: number;
  findings: RuleFinding[];
  securityThreatCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  infoCount: number;
  modelCosts: ModelCostEstimate[];
}

export interface WorkspaceAuditSummary {
  scannedAt: string;
  files: FileAuditResult[];
  workspaceFindings: RuleFinding[];
  totalTokens: number;
  totalSecurityThreats: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  infoCount: number;
  aggregateCosts: ModelCostEstimate[];
}

export type LicenseTier = 'free' | 'pro';
export type LicenseStatus = 'inactive' | 'active' | 'grace_offline' | 'expired' | 'disabled';
export type TrialStatus = 'not_started' | 'active' | 'expiring_soon' | 'expired';
export type AccessSource = 'paid' | 'trial' | 'free';

export interface LicenseState {
  tier: LicenseTier;
  status: LicenseStatus;
  licenseKey?: string;
  instanceId?: string;
  instanceName?: string;
  customerEmail?: string;
  variantName?: string;
  lastValidatedAt?: number;
  expiresAt?: string | null;
}

export interface TrialState {
  status: TrialStatus;
  startedAtMs?: number;
  expiresAtMs?: number;
  daysRemaining: number;
  isProActive: boolean;
  isExpiringSoon: boolean;
}

export interface ProEntitlements {
  tier: LicenseTier;
  source: AccessSource;
  isPaid: boolean;
  isTrial: boolean;
  trial: TrialState;
  multiModelMatrix: boolean;
  sarifExport: boolean;
  unlimitedFileBreakdown: boolean;
  maxFreeFilesInBreakdown: number;
}
