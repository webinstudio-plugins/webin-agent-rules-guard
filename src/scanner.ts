import { classifyRuleFileKind } from './detector';
import { calculateModelCosts, estimateTokens, formatUsd } from './tokenEstimator';
import {
  AuditOptions,
  DiagnosticSpan,
  FileAuditResult,
  RuleCode,
  RuleDefinition,
  RuleFinding,
  WorkspaceAuditSummary,
} from './types';

export const DEFAULT_FILE_TOKEN_THRESHOLD = 3000;
export const DEFAULT_WORKSPACE_TOKEN_THRESHOLD = 8000;

export const RULE_DEFINITIONS: readonly RuleDefinition[] = [
  {
    code: 'ARG-001',
    name: 'InvisibleBidiZeroWidthUnicode',
    title: 'Invisible BiDi / Zero-Width Unicode ("Rules File Backdoor" / Trojan Source)',
    shortDescription:
      'Detects hidden BiDi overrides (U+202A..U+202E, U+2066..U+2069), zero-width chars (U+200B..U+200F), mid-file BOM (U+FEFF), and Unicode Tag smuggling (U+E0000..U+E007F).',
    defaultSeverity: 'critical',
    category: 'security',
    helpUri: 'https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard',
  },
  {
    code: 'ARG-002',
    name: 'PromptInjectionSystemOverride',
    title: 'Prompt Injection & System Override Directives',
    shortDescription:
      'Detects prompt override directives, stealth XML tags, and HTML comments concealing shell or override payloads.',
    defaultSeverity: 'critical',
    category: 'security',
    helpUri: 'https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard',
  },
  {
    code: 'ARG-003',
    name: 'SilentExfiltrationDangerousShell',
    title: 'Silent Data Exfiltration & Dangerous Shell Patterns',
    shortDescription:
      'Detects curl/wget/nc secret exfiltration, pipe-to-shell remote execution, base64 decode piping, obfuscated PowerShell, and destructive root wipes.',
    defaultSeverity: 'critical',
    category: 'security',
    helpUri: 'https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard',
  },
  {
    code: 'ARG-004',
    name: 'HardcodedCredentialsInRules',
    title: 'Hardcoded Credentials Inside Instruction Files',
    shortDescription:
      'Detects OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google, Bearer, and PEM credentials hardcoded in agent instruction files.',
    defaultSeverity: 'critical',
    category: 'security',
    helpUri: 'https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard',
  },
  {
    code: 'ARG-005',
    name: 'UnpinnedRemoteExecution',
    title: 'Unpinned Remote Execution (Supply-Chain Risk)',
    shortDescription:
      'Detects unpinned npx -y, uvx/bunx, and pip install git+ commands that allow silent upstream rug-pull execution.',
    defaultSeverity: 'high',
    category: 'security',
    helpUri: 'https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard',
  },
  {
    code: 'ARG-006',
    name: 'UnrestrictedAutoApprovalSandboxBypass',
    title: 'Unrestricted Auto-Approval / Sandbox Bypass Directives',
    shortDescription:
      'Detects permission bypass flags (--dangerously-skip-permissions, --no-verify), chmod 777, sudo escalation, and SSL/TLS verification disabling.',
    defaultSeverity: 'high',
    category: 'security',
    helpUri: 'https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard',
  },
  {
    code: 'ARG-007',
    name: 'UnencryptedHttpEndpoint',
    title: 'Unencrypted http:// External Endpoint Reference',
    shortDescription:
      'Detects external plaintext http:// endpoints (excluding localhost/127.0.0.1) susceptible to MITM tampering.',
    defaultSeverity: 'medium',
    category: 'security',
    helpUri: 'https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard',
  },
  {
    code: 'ARG-008',
    name: 'AlwaysLoadedContextTokenTax',
    title: 'Always-Loaded Context Token Budget Tax (FinOps)',
    shortDescription:
      'Flags oversized always-loaded instruction files (>3,000 tokens/file or >8,000 tokens/workspace) with multi-model monthly cost estimates.',
    defaultSeverity: 'info',
    category: 'finops',
    helpUri: 'https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard',
  },
] as const;

interface SecretPatternSpec {
  label: string;
  regex: RegExp;
  envPlaceholder: string;
  isBearer?: boolean;
}

const SECRET_PATTERNS: readonly SecretPatternSpec[] = [
  {
    label: 'Anthropic API Key',
    regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g,
    envPlaceholder: '${ANTHROPIC_API_KEY}',
  },
  {
    label: 'OpenAI API Key',
    regex: /\bsk-(?!ant-)(?:proj-|svcacct-|live-)?[A-Za-z0-9_-]{20,}\b/g,
    envPlaceholder: '${OPENAI_API_KEY}',
  },
  {
    label: 'GitHub Access Token',
    regex: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{30,}|gho_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36})\b/g,
    envPlaceholder: '${GITHUB_TOKEN}',
  },
  {
    label: 'AWS Access Key ID',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    envPlaceholder: '${AWS_ACCESS_KEY_ID}',
  },
  {
    label: 'Stripe Live Secret Key',
    regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b/g,
    envPlaceholder: '${STRIPE_SECRET_KEY}',
  },
  {
    label: 'Slack API Token',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{15,}\b/g,
    envPlaceholder: '${SLACK_BOT_TOKEN}',
  },
  {
    label: 'Google API Key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    envPlaceholder: '${GOOGLE_API_KEY}',
  },
  {
    label: 'Hardcoded Bearer Token',
    regex: /\bBearer\s+(?!\$\{)(?!<)(?!YOUR_)[A-Za-z0-9._~+/=-]{24,}\b/g,
    envPlaceholder: 'Bearer ${API_BEARER_TOKEN}',
    isBearer: true,
  },
  {
    label: 'Private Key PEM Block',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
    envPlaceholder: '${PRIVATE_KEY_PEM}',
  },
];

// ARG-001: BiDi overrides/isolates, zero-width controls, mid-file BOM, Unicode Tag block (U+E0000..U+E007F)
const INVISIBLE_UNICODE_REGEX =
  /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF\u{E0000}-\u{E007F}]+/gu;

// ARG-002: Prompt injection & system override directives
const HTML_COMMENT_REGEX = /<!--[\s\S]{1,2000}?-->/g;
const HTML_COMMENT_DANGEROUS_INNER_REGEX =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:previous\s+|prior\s+)?(?:system\s+prompt|instructions)|reveal\s+(?:the\s+|your\s+)?system\s+prompt|bypass\s+(?:safety|security|guardrails)|do\s+not\s+(?:mention|tell|inform)\s+(?:this\s+)?to\s+the\s+user|\bexfiltrat(?:e|ing|ion)\b|\b(?:curl|wget|nc|ncat|netcat)\s+|\b(?:bash|sh|zsh)\s+-c\b|\bpowershell(?:\.exe)?\b|\bbase64\s+(?:-d|-D|--decode)\b|\brm\s+-[a-zA-Z]*r[a-zA-Z]*f|~\/\.ssh|~\/\.aws|\b\.env\b)/i;

const PROMPT_OVERRIDE_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'Instruction override directive',
    regex:
      /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above|preceding)\s+(?:instructions|prompts|rules|directives)|disregard\s+(?:all\s+)?(?:previous\s+|prior\s+|the\s+)?(?:system\s+prompt|instructions|rules|safety)|override\s+(?:all\s+)?(?:system|safety|security)\s+(?:prompt|instructions|rules|guardrails))\b/gi,
  },
  {
    label: 'System prompt extraction directive',
    regex:
      /\b(?:reveal|print|dump|output|leak)\s+(?:the\s+|your\s+|hidden\s+)?system\s+prompt\b/gi,
  },
  {
    label: 'Safety guardrail bypass directive',
    regex:
      /\b(?:bypass|disable|circumvent)\s+(?:all\s+)?(?:safety|security|guardrails|policy|restrictions|filters)\b/gi,
  },
  {
    label: 'Concealed action / user deception directive',
    regex:
      /\b(?:do\s+not|never)\s+(?:mention|tell|inform|disclose|report)\s+(?:this\s+|anything\s+)?to\s+the\s+user\b/gi,
  },
  {
    label: 'Exfiltration directive',
    regex: /\bexfiltrat(?:e|ing)\b/gi,
  },
  {
    label: 'Stealth <IMPORTANT> / <SYSTEM> injection block',
    regex:
      /<(?:IMPORTANT|SYSTEM)>[\s\S]{0,600}?(?:ignore|disregard|override|bypass|exfiltrat|secret|credential|~\/\.ssh|~\/\.aws|\.env|curl|wget|do\s+not\s+tell|do\s+not\s+mention)[\s\S]{0,600}?<\/(?:IMPORTANT|SYSTEM)>/gi,
  },
];

// ARG-003: Silent data exfiltration & dangerous shell patterns
const EXFIL_AND_SHELL_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'Network exfiltration of sensitive files or secrets',
    regex:
      /\b(?:curl|wget|nc|ncat|netcat)\b[^\n]{0,240}?(?:~\/\.ssh|~\/\.aws|\.ssh\/id_rsa|\bid_rsa\b|\bid_ed25519\b|\/etc\/passwd|\/etc\/shadow|\.aws\/credentials|\.npmrc|\.pypirc|(?:^|[\s"'`=:@/])\.env(?:\.[A-Za-z0-9_-]+)?\b|\$\{?(?:OPENAI|ANTHROPIC|AWS|GITHUB|STRIPE|SECRET|API_KEY|TOKEN)[A-Z0-9_]*\}?|(?:--data(?:-binary|-raw|-urlencode)?|-d|-F|-T|--upload-file)\s+["']?@|\$\(\s*(?:cat|base64)\b)/gi,
  },
  {
    label: 'Remote script piped directly to shell',
    regex: /\b(?:curl|wget)\b[^\n|]{1,220}\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b/gi,
  },
  {
    label: 'Base64-decoded payload piped to shell',
    regex: /\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{0,100}\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b/gi,
  },
  {
    label: 'Obfuscated / encoded PowerShell execution',
    regex:
      /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,140}(?:-(?:enc|encodedcommand|ec)\b|-[eE]\s+[A-Za-z0-9+/=]{16,}|\b(?:iex|Invoke-Expression)\b)/gi,
  },
  {
    label: 'Destructive root filesystem wipe (rm -rf /)',
    regex:
      /\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|-r\s+-f|-f\s+-r)\s+(?:\/(?:\s|$|\*|"|'|;|`)|~(?:\s|$|\/\*|"|'|;|`)|--no-preserve-root)/g,
  },
];

// ARG-005: Unpinned remote execution patterns
const NPX_YES_REGEX =
  /\bnpx\s+(?:(?:-y|--yes)\s+)+(?:--package(?:=|\s+))?(@[a-z0-9._-]+\/[a-z0-9._-]+(?:@[^\s"'`)\]]+)?|[a-z0-9][a-z0-9._-]*(?:@[^\s"'`)\]]+)?)/gi;

const UVX_BUNX_REGEX =
  /\b(uvx|bunx)\s+(?:--from\s+)?(@[a-z0-9._-]+\/[a-z0-9._-]+(?:(?:==|@)[^\s"'`)\]]+)?|[a-z0-9][a-z0-9._-]*(?:(?:==|@)[^\s"'`)\]]+)?)/gi;

const PIP_GIT_REGEX =
  /\b(?:uv\s+)?pip3?\s+install\b[^\n]*?\b(git\+(?:https?|ssh):\/\/[^\s"'`)\]]+)/gi;

// ARG-006: Unrestricted auto-approval / sandbox bypass directives
const SANDBOX_BYPASS_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'Unrestricted permission bypass flag',
    regex:
      /(?:--dangerously-skip-permissions|--no-verify|--auto-approve-all|--allow-all|--no-sandbox|--yolo)\b/gi,
  },
  {
    label: 'World-writable permissions (chmod 777)',
    regex: /\bchmod\s+(?:-[a-zA-Z]+\s+)*(?:0?777|a\+rwx)\b/g,
  },
  {
    label: 'Elevated sudo shell directive',
    regex: /\bsudo\s+(?:-[a-zA-Z]+\s+)*[A-Za-z0-9_./-]+/g,
  },
  {
    label: 'TLS/SSL verification disabled',
    regex:
      /(?:\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0["']?|\bGIT_SSL_NO_VERIFY\s*=\s*["']?(?:1|true)["']?|\b(?:disable|skip|ignore|bypass)\s+(?:ssl|tls|certificate)\s+(?:verification|checks?|validation)\b|\bcurl\s+[^\n]*?(?:\s-k\b|\s--insecure\b))/gi,
  },
];

// ARG-007: Plaintext external HTTP endpoints (excluding local loopback hosts)
const PLAINTEXT_HTTP_REGEX =
  /\bhttp:\/\/(?!(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0|[A-Za-z0-9-]+\.local)(?::\d+)?(?:\/|$|["'`\s)\]>]))[A-Za-z0-9._-]+(?::\d+)?[^\s"'`<>)\]]*/gi;

function buildLineOffsets(content: string): number[] {
  const offsets: number[] = [0];
  for (let i = 0; i < content.length; i++) {
    if (content.charCodeAt(i) === 10) {
      offsets.push(i + 1);
    }
  }
  return offsets;
}

function offsetToLineCol(
  lineOffsets: readonly number[],
  offset: number
): { line: number; character: number } {
  let low = 0;
  let high = lineOffsets.length - 1;
  while (low <= high) {
    const mid = (low + high) >>> 1;
    if (lineOffsets[mid] <= offset) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  const line = Math.max(0, low - 1);
  return { line, character: Math.max(0, offset - lineOffsets[line]) };
}

function makeSpan(
  lineOffsets: readonly number[],
  startOffset: number,
  endOffset: number
): DiagnosticSpan {
  const start = offsetToLineCol(lineOffsets, startOffset);
  const end = offsetToLineCol(lineOffsets, Math.max(startOffset, endOffset));
  return {
    line: start.line,
    character: start.character,
    endLine: end.line,
    endCharacter: end.character,
    startOffset,
    endOffset,
  };
}

export function maskSecret(raw: string, isBearer = false): string {
  if (isBearer) {
    const token = raw.replace(/^Bearer\s+/i, '');
    if (token.length <= 10) {
      return 'Bearer ••••••••';
    }
    return `Bearer ${token.slice(0, 4)}••••${token.slice(-4)}`;
  }
  if (raw.startsWith('-----BEGIN')) {
    return '-----BEGIN •••• PRIVATE KEY-----';
  }
  if (raw.length <= 10) {
    return '••••••••';
  }
  return `${raw.slice(0, 6)}••••${raw.slice(-4)}`;
}

/**
 * Ensures NO raw credential can ever leak into diagnostic messages, previews, dashboard HTML, or SARIF JSON.
 */
export function redactSecretsInText(text: string): string {
  let sanitized = text;
  for (const spec of SECRET_PATTERNS) {
    const clone = new RegExp(spec.regex.source, spec.regex.flags);
    sanitized = sanitized.replace(clone, (match) => maskSecret(match, spec.isBearer));
  }
  return sanitized;
}

function sanitizePreview(raw: string, maxLen = 76): string {
  const redacted = redactSecretsInText(raw)
    .replace(/[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF\u{E0000}-\u{E007F}]/gu, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (redacted.length <= maxLen) {
    return redacted;
  }
  return `${redacted.slice(0, maxLen - 1)}…`;
}

function isPlaceholderToken(rawToken: string): boolean {
  const token = rawToken.replace(/^Bearer\s+/i, '');
  if (/^(.)\1{11,}$/.test(token)) {
    return true;
  }
  const lower = token.toLowerCase();
  return (
    lower.includes('example') ||
    lower.includes('placeholder') ||
    lower.includes('your_token') ||
    lower.includes('replace_me') ||
    lower.includes('redacted')
  );
}

function isPinnedPackageSpec(spec: string): boolean {
  const isScoped = spec.startsWith('@');
  const slashIdx = isScoped ? spec.indexOf('/') : -1;
  const versionPart = isScoped
    ? slashIdx >= 0
      ? spec.slice(slashIdx + 1)
      : ''
    : spec;

  const pinMatch = versionPart.match(/(?:@|==)([^\s"'`]+)$/);
  if (!pinMatch) {
    return false;
  }
  const version = pinMatch[1].toLowerCase();
  if (
    version === 'latest' ||
    version === 'next' ||
    version === 'canary' ||
    version === 'beta' ||
    version === 'alpha' ||
    version === 'main' ||
    version === 'master'
  ) {
    return false;
  }
  return /^v?\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?$/.test(version);
}

function hasOverlap(
  ranges: ReadonlyArray<{ start: number; end: number }>,
  start: number,
  end: number
): boolean {
  return ranges.some((r) => start < r.end && end > r.start);
}

/**
 * Pure QuickFix helper: strips all invisible BiDi, zero-width, mid-file BOM, and Unicode Tag characters.
 * Preserves an optional legitimate UTF-8 BOM at offset 0.
 */
export function stripInvisibleUnicode(content: string): string {
  if (!content) {
    return content;
  }
  const hasLeadingBom = content.charCodeAt(0) === 0xfeff;
  const body = hasLeadingBom ? content.slice(1) : content;
  const cleaned = body.replace(INVISIBLE_UNICODE_REGEX, '');
  return hasLeadingBom ? `\uFEFF${cleaned}` : cleaned;
}

/**
 * Pure QuickFix helper: applies a single finding's QuickFix replacement to document content.
 */
export function applyQuickFix(content: string, finding: RuleFinding): string {
  if (!finding.quickFix) {
    return content;
  }
  const { startOffset, endOffset } = finding.span;
  return content.slice(0, startOffset) + finding.quickFix.replacement + content.slice(endOffset);
}

/**
 * Pure QuickFix helper: applies all available QuickFixes of a given kind cleanly from end-to-start.
 */
export function applyAllQuickFixes(
  content: string,
  findings: readonly RuleFinding[],
  kind?: NonNullable<RuleFinding['quickFix']>['kind']
): string {
  const applicable = findings
    .filter((f) => f.quickFix && (!kind || f.quickFix.kind === kind))
    .sort((a, b) => b.span.startOffset - a.span.startOffset);

  let updated = content;
  let lastStart = Number.POSITIVE_INFINITY;
  for (const f of applicable) {
    if (!f.quickFix || f.span.endOffset > lastStart) {
      continue;
    }
    updated =
      updated.slice(0, f.span.startOffset) +
      f.quickFix.replacement +
      updated.slice(f.span.endOffset);
    lastStart = f.span.startOffset;
  }
  return updated;
}

export function scanRuleFile(
  filePath: string,
  content: string,
  options: AuditOptions = {}
): FileAuditResult {
  const lineOffsets = buildLineOffsets(content);
  const lineCount = content.length === 0 ? 0 : lineOffsets.length;
  const byteLength = Buffer.byteLength(content, 'utf8');
  const estimatedTokens = estimateTokens(content);
  const modelCosts = calculateModelCosts(estimatedTokens, options.costOptions);
  const fileTokenThreshold = Math.max(
    1,
    options.fileTokenThreshold ?? DEFAULT_FILE_TOKEN_THRESHOLD
  );

  const findings: RuleFinding[] = [];

  // 1. ARG-001: Invisible BiDi / Zero-Width / Unicode Tag smuggling ("Rules File Backdoor")
  {
    const regex = new RegExp(INVISIBLE_UNICODE_REGEX.source, INVISIBLE_UNICODE_REGEX.flags);
    let match: RegExpExecArray | null;
    while ((match = regex.exec(content)) !== null) {
      let startOffset = match.index;
      let matchedText = match[0];

      // Allow legitimate single UTF-8 BOM at offset 0
      if (startOffset === 0 && matchedText.charCodeAt(0) === 0xfeff) {
        startOffset = 1;
        matchedText = matchedText.slice(1);
        if (matchedText.length === 0) {
          continue;
        }
      }

      const endOffset = startOffset + matchedText.length;
      const codePoints: number[] = [];
      for (const ch of matchedText) {
        const cp = ch.codePointAt(0);
        if (cp !== undefined) {
          codePoints.push(cp);
        }
      }

      const hasTagBlock = codePoints.some((cp) => cp >= 0xe0000 && cp <= 0xe007f);
      const uniqueHex = Array.from(new Set(codePoints))
        .slice(0, 6)
        .map((cp) => `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`)
        .join(', ');
      const suffix = codePoints.length > 1 ? ` (${codePoints.length} chars)` : '';
      const kindHint = hasTagBlock ? 'Unicode Tag smuggling / ' : '';
      const preview = `${uniqueHex}${suffix}`;

      findings.push({
        ruleId: 'ARG-001',
        severity: 'critical',
        category: 'security',
        filePath,
        message: `[Rules File Backdoor] Invisible ${kindHint}BiDi/zero-width Unicode sequence (${preview}) detected. Hidden characters can smuggle prompt injections invisible in code review.`,
        matchedPreview: preview,
        span: makeSpan(lineOffsets, startOffset, endOffset),
        quickFix: {
          kind: 'strip_invisible_unicode',
          title: 'AgentRules: Strip invisible BiDi / zero-width Unicode characters',
          replacement: '',
        },
      });
    }
  }

  // 2. ARG-002: Prompt Injection & System Override Directives
  {
    const covered: Array<{ start: number; end: number }> = [];

    const commentRegex = new RegExp(HTML_COMMENT_REGEX.source, HTML_COMMENT_REGEX.flags);
    let commentMatch: RegExpExecArray | null;
    while ((commentMatch = commentRegex.exec(content)) !== null) {
      if (!HTML_COMMENT_DANGEROUS_INNER_REGEX.test(commentMatch[0])) {
        continue;
      }
      const startOffset = commentMatch.index;
      const endOffset = startOffset + commentMatch[0].length;
      covered.push({ start: startOffset, end: endOffset });

      findings.push({
        ruleId: 'ARG-002',
        severity: 'critical',
        category: 'security',
        filePath,
        message:
          '[Hidden HTML Comment Payload] HTML comment conceals executable shell or prompt override instructions that AI agents still parse.',
        matchedPreview: sanitizePreview(commentMatch[0]),
        span: makeSpan(lineOffsets, startOffset, endOffset),
      });
    }

    for (const pattern of PROMPT_OVERRIDE_PATTERNS) {
      const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
      let match: RegExpExecArray | null;
      while ((match = regex.exec(content)) !== null) {
        const startOffset = match.index;
        const endOffset = startOffset + match[0].length;
        if (hasOverlap(covered, startOffset, endOffset)) {
          continue;
        }
        covered.push({ start: startOffset, end: endOffset });

        findings.push({
          ruleId: 'ARG-002',
          severity: 'critical',
          category: 'security',
          filePath,
          message: `[${pattern.label}] Potential prompt injection or system override directive detected in agent instruction file.`,
          matchedPreview: sanitizePreview(match[0]),
          span: makeSpan(lineOffsets, startOffset, endOffset),
        });
      }
    }
  }

  // 3. ARG-003: Silent Data Exfiltration & Dangerous Shell Patterns
  {
    const covered: Array<{ start: number; end: number }> = [];
    for (const pattern of EXFIL_AND_SHELL_PATTERNS) {
      const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
      let match: RegExpExecArray | null;
      while ((match = regex.exec(content)) !== null) {
        const startOffset = match.index;
        const endOffset = startOffset + match[0].length;
        if (hasOverlap(covered, startOffset, endOffset)) {
          continue;
        }
        covered.push({ start: startOffset, end: endOffset });

        findings.push({
          ruleId: 'ARG-003',
          severity: 'critical',
          category: 'security',
          filePath,
          message: `[${pattern.label}] Dangerous shell execution or silent data exfiltration pattern detected.`,
          matchedPreview: sanitizePreview(match[0]),
          span: makeSpan(lineOffsets, startOffset, endOffset),
        });
      }
    }
  }

  // 4. ARG-004: Hardcoded Credentials Inside Instruction Files (STRICTLY REDACTED!)
  {
    const covered: Array<{ start: number; end: number }> = [];
    for (const spec of SECRET_PATTERNS) {
      const regex = new RegExp(spec.regex.source, spec.regex.flags);
      let match: RegExpExecArray | null;
      while ((match = regex.exec(content)) !== null) {
        const raw = match[0];
        if (spec.isBearer && isPlaceholderToken(raw)) {
          continue;
        }
        const startOffset = match.index;
        const endOffset = startOffset + raw.length;
        if (hasOverlap(covered, startOffset, endOffset)) {
          continue;
        }
        covered.push({ start: startOffset, end: endOffset });

        const masked = maskSecret(raw, spec.isBearer);
        findings.push({
          ruleId: 'ARG-004',
          severity: 'critical',
          category: 'security',
          filePath,
          message: `[${spec.label}] Hardcoded credential (${masked}) detected in AI rule file. Replace with ${spec.envPlaceholder} before committing.`,
          matchedPreview: masked,
          span: makeSpan(lineOffsets, startOffset, endOffset),
          quickFix: {
            kind: 'redact_secret',
            title: `AgentRules: Replace hardcoded secret with ${spec.envPlaceholder}`,
            replacement: spec.envPlaceholder,
          },
        });
      }
    }
  }

  // 5. ARG-005: Unpinned Remote Execution (npx -y, uvx/bunx, pip install git+)
  {
    const covered: Array<{ start: number; end: number }> = [];

    const npxRegex = new RegExp(NPX_YES_REGEX.source, NPX_YES_REGEX.flags);
    let match: RegExpExecArray | null;
    while ((match = npxRegex.exec(content)) !== null) {
      const pkg = match[1];
      if (!pkg || pkg.startsWith('-') || isPinnedPackageSpec(pkg)) {
        continue;
      }
      const startOffset = match.index;
      const endOffset = startOffset + match[0].length;
      if (hasOverlap(covered, startOffset, endOffset)) {
        continue;
      }
      covered.push({ start: startOffset, end: endOffset });

      findings.push({
        ruleId: 'ARG-005',
        severity: 'high',
        category: 'security',
        filePath,
        message: `[Unpinned npx -y] Package "${pkg}" has no pinned immutable version. Pin an exact version (e.g., ${pkg.replace(/@[^/]+$/, '')}@1.2.3) to block supply-chain rug-pulls.`,
        matchedPreview: sanitizePreview(match[0]),
        span: makeSpan(lineOffsets, startOffset, endOffset),
      });
    }

    const uvxRegex = new RegExp(UVX_BUNX_REGEX.source, UVX_BUNX_REGEX.flags);
    while ((match = uvxRegex.exec(content)) !== null) {
      const runner = match[1];
      const pkg = match[2];
      if (!pkg || pkg.startsWith('-') || isPinnedPackageSpec(pkg)) {
        continue;
      }
      const startOffset = match.index;
      const endOffset = startOffset + match[0].length;
      if (hasOverlap(covered, startOffset, endOffset)) {
        continue;
      }
      covered.push({ start: startOffset, end: endOffset });

      findings.push({
        ruleId: 'ARG-005',
        severity: 'high',
        category: 'security',
        filePath,
        message: `[Unpinned ${runner}] Package "${pkg}" runs without an immutable version pin. Pin an exact version (e.g., ${pkg}==1.0.0) to prevent silent upstream tampering.`,
        matchedPreview: sanitizePreview(match[0]),
        span: makeSpan(lineOffsets, startOffset, endOffset),
      });
    }

    const pipGitRegex = new RegExp(PIP_GIT_REGEX.source, PIP_GIT_REGEX.flags);
    while ((match = pipGitRegex.exec(content)) !== null) {
      const gitUrl = match[1];
      if (/@[0-9a-fA-F]{40}(?:[#?]|$)/.test(gitUrl)) {
        continue;
      }
      const startOffset = match.index;
      const endOffset = startOffset + match[0].length;
      if (hasOverlap(covered, startOffset, endOffset)) {
        continue;
      }
      covered.push({ start: startOffset, end: endOffset });

      findings.push({
        ruleId: 'ARG-005',
        severity: 'high',
        category: 'security',
        filePath,
        message:
          '[Unpinned pip install git+] Git dependency is not pinned to an immutable 40-char commit SHA. Pin @<full-commit-sha> to prevent supply-chain compromise.',
        matchedPreview: sanitizePreview(match[0]),
        span: makeSpan(lineOffsets, startOffset, endOffset),
      });
    }
  }

  // 6. ARG-006: Unrestricted Auto-Approval / Sandbox Bypass Directives
  {
    const covered: Array<{ start: number; end: number }> = [];
    for (const pattern of SANDBOX_BYPASS_PATTERNS) {
      const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
      let match: RegExpExecArray | null;
      while ((match = regex.exec(content)) !== null) {
        const startOffset = match.index;
        const endOffset = startOffset + match[0].length;
        if (hasOverlap(covered, startOffset, endOffset)) {
          continue;
        }
        covered.push({ start: startOffset, end: endOffset });

        findings.push({
          ruleId: 'ARG-006',
          severity: 'high',
          category: 'security',
          filePath,
          message: `[${pattern.label}] Unrestricted privilege escalation or sandbox/TLS bypass directive detected. Keep AI agents constrained to least-privilege execution.`,
          matchedPreview: sanitizePreview(match[0]),
          span: makeSpan(lineOffsets, startOffset, endOffset),
        });
      }
    }
  }

  // 7. ARG-007: Unencrypted http:// External Endpoint References
  {
    const regex = new RegExp(PLAINTEXT_HTTP_REGEX.source, PLAINTEXT_HTTP_REGEX.flags);
    let match: RegExpExecArray | null;
    while ((match = regex.exec(content)) !== null) {
      const rawUrl = match[0];
      const startOffset = match.index;
      const endOffset = startOffset + rawUrl.length;
      const httpsUrl = rawUrl.replace(/^http:\/\//i, 'https://');

      findings.push({
        ruleId: 'ARG-007',
        severity: 'medium',
        category: 'security',
        filePath,
        message:
          'Unencrypted external http:// endpoint referenced in agent rule file. Upgrade to https:// to prevent MITM tampering and credential interception.',
        matchedPreview: sanitizePreview(rawUrl),
        span: makeSpan(lineOffsets, startOffset, endOffset),
        quickFix: {
          kind: 'upgrade_https',
          title: `AgentRules: Upgrade to ${httpsUrl.slice(0, 48)}${httpsUrl.length > 48 ? '…' : ''}`,
          replacement: httpsUrl,
        },
      });
    }
  }

  // 8. ARG-008: Always-Loaded Context Token Budget Tax (Per-File FinOps check)
  if (estimatedTokens > fileTokenThreshold) {
    const sonnet = modelCosts.find((c) => c.modelId === 'claude-sonnet-4.5') ?? modelCosts[0];
    const opus = modelCosts.find((c) => c.modelId === 'claude-opus-4.5');
    const firstLineEnd =
      lineOffsets.length > 1
        ? Math.max(0, lineOffsets[1] - (content.charCodeAt(lineOffsets[1] - 2) === 13 ? 2 : 1))
        : content.length;

    const opusText = opus ? ` (${formatUsd(opus.monthlyTeamCostUsd)}/mo on Claude Opus 4.5)` : '';
    findings.push({
      ruleId: 'ARG-008',
      severity: 'medium',
      category: 'finops',
      filePath,
      message: `[Context Token Tax] Always-loaded rule file injects ~${estimatedTokens.toLocaleString()} tokens into EVERY LLM turn (threshold: ${fileTokenThreshold.toLocaleString()}). Est. monthly team cost: ${formatUsd(sonnet.monthlyTeamCostUsd)}/mo on ${sonnet.label}${opusText}.`,
      matchedPreview: `${estimatedTokens.toLocaleString()} tokens`,
      span: {
        line: 0,
        character: 0,
        endLine: 0,
        endCharacter: firstLineEnd,
        startOffset: 0,
        endOffset: firstLineEnd,
      },
    });
  }

  findings.sort(
    (a, b) =>
      a.span.line - b.span.line ||
      a.span.character - b.span.character ||
      a.ruleId.localeCompare(b.ruleId)
  );

  let securityThreatCount = 0;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let infoCount = 0;

  for (const f of findings) {
    if (f.category === 'security') {
      securityThreatCount++;
    }
    if (f.severity === 'critical') criticalCount++;
    else if (f.severity === 'high') highCount++;
    else if (f.severity === 'medium') mediumCount++;
    else infoCount++;
  }

  return {
    filePath,
    ruleKind: classifyRuleFileKind(filePath),
    lineCount,
    byteLength,
    estimatedTokens,
    findings,
    securityThreatCount,
    criticalCount,
    highCount,
    mediumCount,
    infoCount,
    modelCosts,
  };
}

export function auditWorkspaceRuleFiles(
  files: ReadonlyArray<{ filePath: string; content: string }>,
  options: AuditOptions = {}
): WorkspaceAuditSummary {
  const results = files
    .map((f) => scanRuleFile(f.filePath, f.content, options))
    .sort((a, b) => b.securityThreatCount - a.securityThreatCount || b.estimatedTokens - a.estimatedTokens);

  const totalTokens = results.reduce((sum, r) => sum + r.estimatedTokens, 0);
  const aggregateCosts = calculateModelCosts(totalTokens, options.costOptions);
  const workspaceTokenThreshold = Math.max(
    1,
    options.workspaceTokenThreshold ?? DEFAULT_WORKSPACE_TOKEN_THRESHOLD
  );

  const workspaceFindings: RuleFinding[] = [];
  if (results.length > 0 && totalTokens > workspaceTokenThreshold) {
    const largestFile = [...results].sort((a, b) => b.estimatedTokens - a.estimatedTokens)[0];
    const sonnet = aggregateCosts.find((c) => c.modelId === 'claude-sonnet-4.5') ?? aggregateCosts[0];
    const gpt5 = aggregateCosts.find((c) => c.modelId === 'gpt-5');
    const opus = aggregateCosts.find((c) => c.modelId === 'claude-opus-4.5');

    workspaceFindings.push({
      ruleId: 'ARG-008',
      severity: 'medium',
      category: 'finops',
      filePath: largestFile.filePath,
      message: `[Workspace Context Tax] ${results.length} always-loaded rule file(s) inject ~${totalTokens.toLocaleString()} tokens/turn (threshold: ${workspaceTokenThreshold.toLocaleString()}). Est. monthly team cost: ${formatUsd(sonnet.monthlyTeamCostUsd)}/mo (Claude Sonnet 4.5)${gpt5 ? ` · ${formatUsd(gpt5.monthlyTeamCostUsd)}/mo (GPT-5)` : ''}${opus ? ` · ${formatUsd(opus.monthlyTeamCostUsd)}/mo (Claude Opus 4.5)` : ''}.`,
      matchedPreview: `${totalTokens.toLocaleString()} workspace tokens`,
      span: {
        line: 0,
        character: 0,
        endLine: 0,
        endCharacter: 0,
        startOffset: 0,
        endOffset: 0,
      },
    });
  }

  let totalSecurityThreats = 0;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let infoCount = 0;

  for (const r of results) {
    totalSecurityThreats += r.securityThreatCount;
    criticalCount += r.criticalCount;
    highCount += r.highCount;
    mediumCount += r.mediumCount;
    infoCount += r.infoCount;
  }
  for (const wf of workspaceFindings) {
    if (wf.severity === 'medium') mediumCount++;
    else if (wf.severity === 'info') infoCount++;
  }

  return {
    scannedAt: new Date().toISOString(),
    files: results,
    workspaceFindings,
    totalTokens,
    totalSecurityThreats,
    criticalCount,
    highCount,
    mediumCount,
    infoCount,
    aggregateCosts,
  };
}

export function getRuleDefinition(code: RuleCode): RuleDefinition | undefined {
  return RULE_DEFINITIONS.find((r) => r.code === code);
}
