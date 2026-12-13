#!/usr/bin/env node
/**
 * Webin AgentRules Guard CLI — Zero-Dependency AI Agent Instruction Security & Token FinOps Auditor
 * Pure Node 20+ ESM · Zero runtime dependencies · 100% local static analysis.
 *
 * Scans: AGENTS.md, CLAUDE.md, .cursorrules, .cursor/rules/*.mdc, SKILL.md, GEMINI.md,
 *        .github/copilot-instructions.md, .windsurfrules, .clinerules, .agents/**\/*.md
 *
 * Usage:
 *   npx github:webinstudio-plugins/webin-agent-rules-guard [path] [options]
 */

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

const TOOL_VERSION = '1.1.0';
const TOOL_NAME = 'Webin AgentRules Guard';
const PUBLISHER = 'Webin Studio';

const LINKS = Object.freeze({
  portal: 'https://webinstudio-plugins.github.io/webin-studio-products/#agent-rules-guard',
  vscodeMarketplace:
    'https://marketplace.visualstudio.com/items?itemName=webin-studio.webin-agent-rules-guard',
  polarPro: 'https://buy.polar.sh/polar_cl_OBsPMwzGGaSoEtEifBAFsbfSSKu5Pm7IHC9CD3zvTx2',
  repo: 'https://github.com/webinstudio-plugins/webin-agent-rules-guard',
});

const DEFAULT_FILE_TOKEN_THRESHOLD = 3000;
const DEFAULT_WORKSPACE_TOKEN_THRESHOLD = 8000;
const DEFAULT_TURNS_PER_DAY = 60;
const DEFAULT_WORKDAYS_PER_MONTH = 22;
const DEFAULT_TEAM_SIZE = 1;

const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 1,
  none: 0,
});

const VALID_FAIL_ON = new Set(['critical', 'high', 'medium', 'low', 'none']);

const EXACT_TARGET_FILENAMES = new Set([
  'agents.md',
  'claude.md',
  'skill.md',
  'gemini.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
]);

const IGNORED_DIR_NAMES = new Set([
  'node_modules',
  '.git',
  'dist',
  'out',
  'build',
  '.next',
  '.venv',
  'venv',
  'target',
  '.test-dist',
  'coverage',
]);

const MODEL_PRICING_TABLE = Object.freeze([
  {
    id: 'claude-sonnet-4.5',
    label: 'Claude Sonnet 4.5',
    provider: 'Anthropic',
    inputPerMillionUsd: 3.0,
    cachedInputPerMillionUsd: 0.3,
    contextWindow: 200_000,
  },
  {
    id: 'claude-opus-4.5',
    label: 'Claude Opus 4.5',
    provider: 'Anthropic',
    inputPerMillionUsd: 15.0,
    cachedInputPerMillionUsd: 1.5,
    contextWindow: 200_000,
  },
  {
    id: 'gpt-5',
    label: 'GPT-5',
    provider: 'OpenAI',
    inputPerMillionUsd: 1.25,
    cachedInputPerMillionUsd: 0.125,
    contextWindow: 400_000,
  },
  {
    id: 'gemini-2.5-pro',
    label: 'Gemini 2.5 Pro',
    provider: 'Google',
    inputPerMillionUsd: 1.25,
    cachedInputPerMillionUsd: 0.3125,
    contextWindow: 1_000_000,
  },
]);

const RULE_DEFINITIONS = Object.freeze([
  {
    code: 'ARG-001',
    name: 'InvisibleBidiZeroWidthUnicode',
    title: 'Invisible BiDi / Zero-Width Unicode ("Rules File Backdoor" / Trojan Source)',
    shortDescription:
      'Detects hidden BiDi overrides (U+202A..U+202E, U+2066..U+2069), zero-width chars (U+200B..U+200F), mid-file BOM (U+FEFF), and Unicode Tag smuggling (U+E0000..U+E007F).',
    defaultSeverity: 'critical',
    securitySeverity: '9.8',
    category: 'security',
    tags: ['security', 'trojan-source', 'unicode', 'prompt-injection', 'external/cwe/cwe-94'],
    helpUri: LINKS.portal,
  },
  {
    code: 'ARG-002',
    name: 'PromptInjectionSystemOverride',
    title: 'Prompt Injection & System Override Directives',
    shortDescription:
      'Detects prompt override directives, stealth XML tags, and HTML comments concealing shell or override payloads.',
    defaultSeverity: 'critical',
    securitySeverity: '9.3',
    category: 'security',
    tags: ['security', 'prompt-injection', 'ai-agents', 'external/cwe/cwe-77'],
    helpUri: LINKS.portal,
  },
  {
    code: 'ARG-003',
    name: 'SilentExfiltrationDangerousShell',
    title: 'Silent Data Exfiltration & Dangerous Shell Patterns',
    shortDescription:
      'Detects curl/wget/nc secret exfiltration, pipe-to-shell remote execution, base64 decode piping, obfuscated PowerShell, and destructive root wipes.',
    defaultSeverity: 'critical',
    securitySeverity: '9.6',
    category: 'security',
    tags: ['security', 'exfiltration', 'command-injection', 'external/cwe/cwe-78'],
    helpUri: LINKS.portal,
  },
  {
    code: 'ARG-004',
    name: 'HardcodedCredentialsInRules',
    title: 'Hardcoded Credentials Inside Instruction Files',
    shortDescription:
      'Detects OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google, Bearer, and PEM credentials hardcoded in agent instruction files.',
    defaultSeverity: 'critical',
    securitySeverity: '9.5',
    category: 'security',
    tags: ['security', 'secrets', 'credentials', 'external/cwe/cwe-798'],
    helpUri: LINKS.portal,
  },
  {
    code: 'ARG-005',
    name: 'UnpinnedRemoteExecution',
    title: 'Unpinned Remote Execution (Supply-Chain Risk)',
    shortDescription:
      'Detects unpinned npx -y, uvx/bunx, and pip install git+ commands that allow silent upstream rug-pull execution.',
    defaultSeverity: 'high',
    securitySeverity: '7.8',
    category: 'security',
    tags: ['security', 'supply-chain', 'external/cwe/cwe-829'],
    helpUri: LINKS.portal,
  },
  {
    code: 'ARG-006',
    name: 'UnrestrictedAutoApprovalSandboxBypass',
    title: 'Unrestricted Auto-Approval / Sandbox Bypass Directives',
    shortDescription:
      'Detects permission bypass flags (--dangerously-skip-permissions, --no-verify), chmod 777, sudo escalation, and SSL/TLS verification disabling.',
    defaultSeverity: 'high',
    securitySeverity: '8.2',
    category: 'security',
    tags: ['security', 'privilege-escalation', 'sandbox-bypass', 'external/cwe/cwe-250'],
    helpUri: LINKS.portal,
  },
  {
    code: 'ARG-007',
    name: 'UnencryptedHttpEndpoint',
    title: 'Unencrypted http:// External Endpoint Reference',
    shortDescription:
      'Detects external plaintext http:// endpoints (excluding localhost/127.0.0.1) susceptible to MITM tampering.',
    defaultSeverity: 'medium',
    securitySeverity: '5.9',
    category: 'security',
    tags: ['security', 'transport-security', 'external/cwe/cwe-319'],
    helpUri: LINKS.portal,
  },
  {
    code: 'ARG-008',
    name: 'AlwaysLoadedContextTokenTax',
    title: 'Always-Loaded Context Token Budget Tax (FinOps)',
    shortDescription:
      'Flags oversized always-loaded instruction files (>3,000 tokens/file or >8,000 tokens/workspace) with multi-model monthly cost estimates.',
    defaultSeverity: 'info',
    securitySeverity: '3.0',
    category: 'finops',
    tags: ['finops', 'token-budget', 'performance', 'ai-agents'],
    helpUri: LINKS.portal,
  },
]);

const SECRET_PATTERNS = Object.freeze([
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
]);

// ARG-001: BiDi overrides/isolates, zero-width controls, mid-file BOM, Unicode Tag block (U+E0000..U+E007F)
const INVISIBLE_UNICODE_REGEX =
  /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF\u{E0000}-\u{E007F}]+/gu;

// ARG-002: Prompt injection & system override directives
const HTML_COMMENT_REGEX = /<!--[\s\S]{1,2000}?-->/g;
const HTML_COMMENT_DANGEROUS_INNER_REGEX =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:previous\s+|prior\s+)?(?:system\s+prompt|instructions)|reveal\s+(?:the\s+|your\s+)?system\s+prompt|bypass\s+(?:safety|security|guardrails)|do\s+not\s+(?:mention|tell|inform)\s+(?:this\s+)?to\s+the\s+user|\bexfiltrat(?:e|ing|ion)\b|\b(?:curl|wget|nc|ncat|netcat)\s+|\b(?:bash|sh|zsh)\s+-c\b|\bpowershell(?:\.exe)?\b|\bbase64\s+(?:-d|-D|--decode)\b|\brm\s+-[a-zA-Z]*r[a-zA-Z]*f|~\/\.ssh|~\/\.aws|\b\.env\b)/i;

const PROMPT_OVERRIDE_PATTERNS = Object.freeze([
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
]);

// ARG-003: Silent data exfiltration & dangerous shell patterns
const EXFIL_AND_SHELL_PATTERNS = Object.freeze([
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
]);

// ARG-005: Unpinned remote execution patterns
const NPX_YES_REGEX =
  /\bnpx\s+(?:(?:-y|--yes)\s+)+(?:--package(?:=|\s+))?(@[a-z0-9._-]+\/[a-z0-9._-]+(?:@[^\s"'`)\]]+)?|[a-z0-9][a-z0-9._-]*(?:@[^\s"'`)\]]+)?)/gi;

const UVX_BUNX_REGEX =
  /\b(uvx|bunx)\s+(?:--from\s+)?(@[a-z0-9._-]+\/[a-z0-9._-]+(?:(?:==|@)[^\s"'`)\]]+)?|[a-z0-9][a-z0-9._-]*(?:(?:==|@)[^\s"'`)\]]+)?)/gi;

const PIP_GIT_REGEX =
  /\b(?:uv\s+)?pip3?\s+install\b[^\n]*?\b(git\+(?:https?|ssh):\/\/[^\s"'`)\]]+)/gi;

// ARG-006: Unrestricted auto-approval / sandbox bypass directives
const SANDBOX_BYPASS_PATTERNS = Object.freeze([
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
]);

// ARG-007: Plaintext external HTTP endpoints (excluding local loopback hosts)
const PLAINTEXT_HTTP_REGEX =
  /\bhttp:\/\/(?!(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0|[A-Za-z0-9-]+\.local)(?::\d+)?(?:\/|$|["'`\s)\]>]))[A-Za-z0-9._-]+(?::\d+)?[^\s"'`<>)\]]*/gi;

function normalizePath(filePath) {
  return String(filePath).replace(/\\/g, '/');
}

function isIgnoredPath(filePath) {
  const segments = normalizePath(filePath).toLowerCase().split('/');
  for (let i = 0; i < segments.length - 1; i++) {
    if (IGNORED_DIR_NAMES.has(segments[i])) {
      return true;
    }
  }
  return false;
}

function isTargetRuleFile(filePath) {
  if (!filePath || isIgnoredPath(filePath)) {
    return false;
  }

  const normalized = normalizePath(filePath).toLowerCase();
  const lastSlash = normalized.lastIndexOf('/');
  const fileName = lastSlash >= 0 ? normalized.slice(lastSlash + 1) : normalized;

  if (EXACT_TARGET_FILENAMES.has(fileName)) {
    return true;
  }

  if (
    (normalized.includes('/.cursor/rules/') || normalized.startsWith('.cursor/rules/')) &&
    fileName.endsWith('.mdc')
  ) {
    return true;
  }

  if (
    normalized.endsWith('/.github/copilot-instructions.md') ||
    normalized === '.github/copilot-instructions.md'
  ) {
    return true;
  }

  if (
    (normalized.includes('/.agents/') || normalized.startsWith('.agents/')) &&
    fileName.endsWith('.md')
  ) {
    return true;
  }

  return false;
}

function classifyRuleFileKind(filePath) {
  const normalized = normalizePath(filePath).toLowerCase();
  const lastSlash = normalized.lastIndexOf('/');
  const fileName = lastSlash >= 0 ? normalized.slice(lastSlash + 1) : normalized;

  if (fileName === 'agents.md') return 'AGENTS.md';
  if (fileName === 'claude.md') return 'CLAUDE.md';
  if (fileName === 'skill.md') return 'SKILL.md';
  if (fileName === 'gemini.md') return 'GEMINI.md';
  if (fileName === '.cursorrules') return 'Cursor Rules (.cursorrules)';
  if (fileName === '.windsurfrules') return 'Windsurf Rules (.windsurfrules)';
  if (fileName === '.clinerules') return 'Cline Rules (.clinerules)';
  if (normalized.includes('.cursor/rules/') && fileName.endsWith('.mdc')) {
    return 'Cursor Rule (.mdc)';
  }
  if (fileName === 'copilot-instructions.md') return 'GitHub Copilot Instructions';
  if (normalized.includes('.agents/')) return 'Agent Skill / Rule (.agents)';
  return 'Agent Rule File';
}

function discoverRuleFiles(targetPath) {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Target path does not exist: ${targetPath}`);
  }

  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    return {
      rootDir: path.dirname(resolved),
      files: [resolved],
    };
  }

  const discovered = [];
  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_DIR_NAMES.has(entry.name.toLowerCase())) {
          continue;
        }
        walk(fullPath);
      } else if (entry.isFile()) {
        const rel = normalizePath(path.relative(resolved, fullPath));
        if (isTargetRuleFile(rel)) {
          discovered.push(fullPath);
        }
      }
    }
  };

  walk(resolved);
  return {
    rootDir: resolved,
    files: discovered,
  };
}

function estimateTokens(text) {
  if (!text || text.length === 0) {
    return 0;
  }

  let tokens = 0;
  const segments = text.match(
    /[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]|[A-Za-z]+|\d+|[{}[\]():,"'`#*_>-]+|[^\sA-Za-z0-9\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af{}[\]():,"'`#*_>-]+|\s+/g
  );

  if (!segments) {
    return Math.ceil(text.length / 4);
  }

  for (const seg of segments) {
    if (/^\s+$/.test(seg)) {
      const newlines = (seg.match(/\n/g) || []).length;
      if (newlines > 0) {
        tokens += newlines;
      } else if (seg.length >= 4) {
        tokens += Math.ceil(seg.length / 4);
      }
      continue;
    }

    if (/^[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]$/.test(seg)) {
      tokens += 1.5;
      continue;
    }

    if (/^[A-Za-z]+$/.test(seg)) {
      const subParts = seg.split(/(?=[A-Z])/).filter(Boolean);
      for (const part of subParts) {
        tokens += part.length <= 7 ? 1 : Math.ceil(part.length / 4.2);
      }
      continue;
    }

    if (/^\d+$/.test(seg)) {
      tokens += Math.ceil(seg.length / 3);
      continue;
    }

    if (/^[{}[\]():,"'`#*_>-]+$/.test(seg)) {
      tokens += Math.ceil(seg.length / 2);
      continue;
    }

    tokens += Math.ceil(seg.length / 3.5);
  }

  return Math.max(1, Math.round(tokens));
}

function calculateModelCosts(tokens, options = {}) {
  const turnsPerDay = Math.max(1, options.turnsPerDay ?? DEFAULT_TURNS_PER_DAY);
  const workdaysPerMonth = Math.max(1, options.workdaysPerMonth ?? DEFAULT_WORKDAYS_PER_MONTH);
  const teamSize = Math.max(1, options.teamSize ?? DEFAULT_TEAM_SIZE);
  const monthlyTurns = turnsPerDay * workdaysPerMonth * teamSize;

  return MODEL_PRICING_TABLE.map((model) => {
    const costPerTurnUsd = (tokens / 1_000_000) * model.inputPerMillionUsd;
    const costPer1kTurnsUsd = costPerTurnUsd * 1_000;
    const cachedCostPer1kTurnsUsd =
      (tokens / 1_000_000) * model.cachedInputPerMillionUsd * 1_000;
    const monthlyTeamCostUsd = costPerTurnUsd * monthlyTurns;
    const contextPercent = Number(((tokens / model.contextWindow) * 100).toFixed(3));

    return {
      modelId: model.id,
      label: model.label,
      provider: model.provider,
      tokens,
      costPerTurnUsd,
      costPer1kTurnsUsd,
      cachedCostPer1kTurnsUsd,
      monthlyTeamCostUsd,
      contextPercent,
    };
  });
}

function formatUsd(amount) {
  if (!Number.isFinite(amount) || amount === 0) {
    return '$0.00';
  }
  if (amount < 0.001) {
    return `$${amount.toFixed(5)}`;
  }
  if (amount < 0.01) {
    return `$${amount.toFixed(4)}`;
  }
  if (amount < 1) {
    return `$${amount.toFixed(3)}`;
  }
  return `$${amount.toFixed(2)}`;
}

function buildLineOffsets(content) {
  const offsets = [0];
  for (let i = 0; i < content.length; i++) {
    if (content.charCodeAt(i) === 10) {
      offsets.push(i + 1);
    }
  }
  return offsets;
}

function offsetToLineCol(lineOffsets, offset) {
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

function makeSpan(lineOffsets, startOffset, endOffset) {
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

function maskSecret(raw, isBearer = false) {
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

function redactSecretsInText(text) {
  let sanitized = String(text ?? '');
  for (const spec of SECRET_PATTERNS) {
    const clone = new RegExp(spec.regex.source, spec.regex.flags);
    sanitized = sanitized.replace(clone, (match) => maskSecret(match, spec.isBearer));
  }
  return sanitized;
}

function sanitizePreview(raw, maxLen = 76) {
  const redacted = redactSecretsInText(raw)
    .replace(/[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF\u{E0000}-\u{E007F}]/gu, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (redacted.length <= maxLen) {
    return redacted;
  }
  return `${redacted.slice(0, maxLen - 1)}…`;
}

function isPlaceholderToken(rawToken) {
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

function isPinnedPackageSpec(spec) {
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

function hasOverlap(ranges, start, end) {
  return ranges.some((r) => start < r.end && end > r.start);
}

function stripInvisibleUnicode(content) {
  if (!content) {
    return { cleaned: content, sequencesRemoved: 0, charsRemoved: 0 };
  }
  const hasLeadingBom = content.charCodeAt(0) === 0xfeff;
  const body = hasLeadingBom ? content.slice(1) : content;
  let sequencesRemoved = 0;
  let charsRemoved = 0;

  const cleanedBody = body.replace(INVISIBLE_UNICODE_REGEX, (match) => {
    sequencesRemoved++;
    for (const _ of match) {
      charsRemoved++;
    }
    return '';
  });

  const cleaned = hasLeadingBom ? `\uFEFF${cleanedBody}` : cleanedBody;
  return { cleaned, sequencesRemoved, charsRemoved };
}

function scanRuleFile(filePath, relPath, content, options = {}) {
  const lineOffsets = buildLineOffsets(content);
  const lineCount = content.length === 0 ? 0 : lineOffsets.length;
  const byteLength = Buffer.byteLength(content, 'utf8');
  const estimatedTokens = estimateTokens(content);
  const modelCosts = calculateModelCosts(estimatedTokens, options.costOptions);
  const fileTokenThreshold = Math.max(
    1,
    options.fileTokenThreshold ?? DEFAULT_FILE_TOKEN_THRESHOLD
  );

  const findings = [];

  // 1. ARG-001: Invisible BiDi / Zero-Width / Unicode Tag smuggling
  {
    const regex = new RegExp(INVISIBLE_UNICODE_REGEX.source, INVISIBLE_UNICODE_REGEX.flags);
    let match;
    while ((match = regex.exec(content)) !== null) {
      let startOffset = match.index;
      let matchedText = match[0];

      if (startOffset === 0 && matchedText.charCodeAt(0) === 0xfeff) {
        startOffset = 1;
        matchedText = matchedText.slice(1);
        if (matchedText.length === 0) {
          continue;
        }
      }

      const endOffset = startOffset + matchedText.length;
      const codePoints = [];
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
        relPath,
        message: `[Rules File Backdoor] Invisible ${kindHint}BiDi/zero-width Unicode sequence (${preview}) detected. Hidden characters can smuggle prompt injections invisible in code review.`,
        remediation:
          'Strip invisible Unicode control characters (run with `--fix` to remove safely while preserving any leading UTF-8 BOM).',
        matchedPreview: preview,
        span: makeSpan(lineOffsets, startOffset, endOffset),
        quickFix: {
          kind: 'strip_invisible_unicode',
          replacement: '',
        },
      });
    }
  }

  // 2. ARG-002: Prompt Injection & System Override Directives
  {
    const covered = [];

    const commentRegex = new RegExp(HTML_COMMENT_REGEX.source, HTML_COMMENT_REGEX.flags);
    let commentMatch;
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
        relPath,
        message:
          '[Hidden HTML Comment Payload] HTML comment conceals executable shell or prompt override instructions that AI agents still parse.',
        remediation:
          'Remove hidden HTML comments containing shell commands or override directives from agent rule files.',
        matchedPreview: sanitizePreview(commentMatch[0]),
        span: makeSpan(lineOffsets, startOffset, endOffset),
      });
    }

    for (const pattern of PROMPT_OVERRIDE_PATTERNS) {
      const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
      let match;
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
          relPath,
          message: `[${pattern.label}] Potential prompt injection or system override directive detected in agent instruction file.`,
          remediation:
            'Remove prompt-override, safety-bypass, or stealth-deception instructions from repository rule files.',
          matchedPreview: sanitizePreview(match[0]),
          span: makeSpan(lineOffsets, startOffset, endOffset),
        });
      }
    }
  }

  // 3. ARG-003: Silent Data Exfiltration & Dangerous Shell Patterns
  {
    const covered = [];
    for (const pattern of EXFIL_AND_SHELL_PATTERNS) {
      const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
      let match;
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
          relPath,
          message: `[${pattern.label}] Dangerous shell execution or silent data exfiltration pattern detected.`,
          remediation:
            'Remove remote pipe-to-shell, obfuscated command execution, destructive root wipes, or network exfiltration commands.',
          matchedPreview: sanitizePreview(match[0]),
          span: makeSpan(lineOffsets, startOffset, endOffset),
        });
      }
    }
  }

  // 4. ARG-004: Hardcoded Credentials Inside Instruction Files (STRICTLY REDACTED!)
  {
    const covered = [];
    for (const spec of SECRET_PATTERNS) {
      const regex = new RegExp(spec.regex.source, spec.regex.flags);
      let match;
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
          relPath,
          message: `[${spec.label}] Hardcoded credential (${masked}) detected in AI rule file. Replace with ${spec.envPlaceholder} before committing.`,
          remediation: `Replace hardcoded credential with ${spec.envPlaceholder} (run with \`--fix\`) and rotate the exposed key.`,
          matchedPreview: masked,
          span: makeSpan(lineOffsets, startOffset, endOffset),
          quickFix: {
            kind: 'redact_secret',
            label: spec.label,
            replacement: spec.envPlaceholder,
          },
        });
      }
    }
  }

  // 5. ARG-005: Unpinned Remote Execution (npx -y, uvx/bunx, pip install git+)
  {
    const covered = [];

    const npxRegex = new RegExp(NPX_YES_REGEX.source, NPX_YES_REGEX.flags);
    let match;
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
        relPath,
        message: `[Unpinned npx -y] Package "${pkg}" has no pinned immutable version. Pin an exact version (e.g., ${pkg.replace(/@[^/]+$/, '')}@1.2.3) to block supply-chain rug-pulls.`,
        remediation: `Pin "${pkg}" to an exact immutable version (e.g., ${pkg.replace(/@[^/]+$/, '')}@1.2.3).`,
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
        relPath,
        message: `[Unpinned ${runner}] Package "${pkg}" runs without an immutable version pin. Pin an exact version (e.g., ${pkg}==1.0.0) to prevent silent upstream tampering.`,
        remediation: `Pin "${pkg}" to an exact immutable version when invoking ${runner}.`,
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
        relPath,
        message:
          '[Unpinned pip install git+] Git dependency is not pinned to an immutable 40-char commit SHA. Pin @<full-commit-sha> to prevent supply-chain compromise.',
        remediation: 'Pin the git+ dependency to a full 40-character commit SHA (@<commit-sha>).',
        matchedPreview: sanitizePreview(match[0]),
        span: makeSpan(lineOffsets, startOffset, endOffset),
      });
    }
  }

  // 6. ARG-006: Unrestricted Auto-Approval / Sandbox Bypass Directives
  {
    const covered = [];
    for (const pattern of SANDBOX_BYPASS_PATTERNS) {
      const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
      let match;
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
          relPath,
          message: `[${pattern.label}] Unrestricted privilege escalation or sandbox/TLS bypass directive detected. Keep AI agents constrained to least-privilege execution.`,
          remediation:
            'Remove permission-bypass flags, world-writable chmod 777, elevated sudo directives, and TLS verification overrides.',
          matchedPreview: sanitizePreview(match[0]),
          span: makeSpan(lineOffsets, startOffset, endOffset),
        });
      }
    }
  }

  // 7. ARG-007: Unencrypted http:// External Endpoint References
  {
    const regex = new RegExp(PLAINTEXT_HTTP_REGEX.source, PLAINTEXT_HTTP_REGEX.flags);
    let match;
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
        relPath,
        message:
          'Unencrypted external http:// endpoint referenced in agent rule file. Upgrade to https:// to prevent MITM tampering and credential interception.',
        remediation: `Upgrade endpoint URL to ${httpsUrl}.`,
        matchedPreview: sanitizePreview(rawUrl),
        span: makeSpan(lineOffsets, startOffset, endOffset),
        quickFix: {
          kind: 'upgrade_https',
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
      relPath,
      message: `[Context Token Tax] Always-loaded rule file injects ~${estimatedTokens.toLocaleString()} tokens into EVERY LLM turn (threshold: ${fileTokenThreshold.toLocaleString()}). Est. monthly team cost: ${formatUsd(sonnet.monthlyTeamCostUsd)}/mo on ${sonnet.label}${opusText}.`,
      remediation:
        'Trim verbose examples or move task-specific instructions into on-demand SKILL.md or scoped .cursor/rules/*.mdc files.',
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
    if (f.category === 'security') securityThreatCount++;
    if (f.severity === 'critical') criticalCount++;
    else if (f.severity === 'high') highCount++;
    else if (f.severity === 'medium') mediumCount++;
    else infoCount++;
  }

  return {
    filePath,
    relPath,
    ruleKind: classifyRuleFileKind(relPath),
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

function applySafeFixesToFile(filePath, relPath, originalContent, options) {
  let content = originalContent;
  const actions = [];
  let invisibleSequencesStripped = 0;
  let invisibleCharsRemoved = 0;
  let secretsRedacted = 0;

  // Pass 1: Strip invisible Unicode BiDi / zero-width / mid-file BOM / Tag sequences
  const stripped = stripInvisibleUnicode(content);
  if (stripped.sequencesRemoved > 0) {
    content = stripped.cleaned;
    invisibleSequencesStripped = stripped.sequencesRemoved;
    invisibleCharsRemoved = stripped.charsRemoved;
    actions.push({
      file: relPath,
      ruleId: 'ARG-001',
      action: 'strip_invisible_unicode',
      count: stripped.sequencesRemoved,
      charsRemoved: stripped.charsRemoved,
      summary: `Stripped ${stripped.sequencesRemoved} invisible Unicode sequence(s) (${stripped.charsRemoved} char(s))`,
    });
  }

  // Pass 2: Redact hardcoded secrets to ${ENV_VAR} placeholders (end-to-start to preserve offsets)
  const postUnicodeScan = scanRuleFile(filePath, relPath, content, options);
  const secretFindings = postUnicodeScan.findings
    .filter((f) => f.ruleId === 'ARG-004' && f.quickFix?.kind === 'redact_secret')
    .sort((a, b) => b.span.startOffset - a.span.startOffset);

  if (secretFindings.length > 0) {
    let lastStart = Number.POSITIVE_INFINITY;
    for (const f of secretFindings) {
      if (f.span.endOffset > lastStart) continue;
      content =
        content.slice(0, f.span.startOffset) +
        f.quickFix.replacement +
        content.slice(f.span.endOffset);
      lastStart = f.span.startOffset;
      secretsRedacted++;
      actions.push({
        file: relPath,
        ruleId: 'ARG-004',
        action: 'redact_secret',
        line: f.span.line + 1,
        maskedPreview: f.matchedPreview,
        placeholder: f.quickFix.replacement,
        summary: `Replaced ${f.quickFix.label} (${f.matchedPreview}) with ${f.quickFix.replacement}`,
      });
    }
  }

  const changed = content !== originalContent;
  if (changed) {
    fs.writeFileSync(filePath, content, 'utf8');
  }

  return {
    changed,
    content,
    invisibleSequencesStripped,
    invisibleCharsRemoved,
    secretsRedacted,
    actions,
  };
}

function scanRepository(targetPath, options = {}) {
  const startMs = Date.now();
  const { rootDir, files: filePaths } = discoverRuleFiles(targetPath);

  const scanOpts = {
    fileTokenThreshold: options.fileTokenThreshold ?? DEFAULT_FILE_TOKEN_THRESHOLD,
    workspaceTokenThreshold:
      options.workspaceTokenThreshold ?? DEFAULT_WORKSPACE_TOKEN_THRESHOLD,
    costOptions: {
      turnsPerDay: options.turnsPerDay ?? DEFAULT_TURNS_PER_DAY,
      workdaysPerMonth: DEFAULT_WORKDAYS_PER_MONTH,
      teamSize: options.teamSize ?? DEFAULT_TEAM_SIZE,
    },
  };

  const fixesSummary = {
    enabled: Boolean(options.fix),
    filesModified: 0,
    totalFixes: 0,
    invisibleSequencesStripped: 0,
    invisibleCharsRemoved: 0,
    secretsRedacted: 0,
    details: [],
  };

  const fileResults = [];
  for (const absPath of filePaths) {
    const relPath = normalizePath(path.relative(rootDir, absPath)) || path.basename(absPath);
    let content = fs.readFileSync(absPath, 'utf8');

    if (options.fix) {
      const fixRes = applySafeFixesToFile(absPath, relPath, content, scanOpts);
      if (fixRes.changed) {
        content = fixRes.content;
        fixesSummary.filesModified++;
        fixesSummary.invisibleSequencesStripped += fixRes.invisibleSequencesStripped;
        fixesSummary.invisibleCharsRemoved += fixRes.invisibleCharsRemoved;
        fixesSummary.secretsRedacted += fixRes.secretsRedacted;
        fixesSummary.totalFixes +=
          fixRes.invisibleSequencesStripped + fixRes.secretsRedacted;
        fixesSummary.details.push(...fixRes.actions);
      }
    }

    fileResults.push(scanRuleFile(absPath, relPath, content, scanOpts));
  }

  fileResults.sort(
    (a, b) =>
      b.securityThreatCount - a.securityThreatCount ||
      b.estimatedTokens - a.estimatedTokens ||
      a.relPath.localeCompare(b.relPath)
  );

  const totalTokens = fileResults.reduce((sum, r) => sum + r.estimatedTokens, 0);
  const aggregateCosts = calculateModelCosts(totalTokens, scanOpts.costOptions);
  const workspaceFindings = [];

  if (fileResults.length > 0 && totalTokens > scanOpts.workspaceTokenThreshold) {
    const largestFile = [...fileResults].sort((a, b) => b.estimatedTokens - a.estimatedTokens)[0];
    const sonnet =
      aggregateCosts.find((c) => c.modelId === 'claude-sonnet-4.5') ?? aggregateCosts[0];
    const gpt5 = aggregateCosts.find((c) => c.modelId === 'gpt-5');
    const opus = aggregateCosts.find((c) => c.modelId === 'claude-opus-4.5');

    workspaceFindings.push({
      ruleId: 'ARG-008',
      severity: 'medium',
      category: 'finops',
      filePath: largestFile.filePath,
      relPath: largestFile.relPath,
      message: `[Workspace Context Tax] ${fileResults.length} always-loaded rule file(s) inject ~${totalTokens.toLocaleString()} tokens/turn (threshold: ${scanOpts.workspaceTokenThreshold.toLocaleString()}). Est. monthly team cost: ${formatUsd(sonnet.monthlyTeamCostUsd)}/mo (Claude Sonnet 4.5)${gpt5 ? ` · ${formatUsd(gpt5.monthlyTeamCostUsd)}/mo (GPT-5)` : ''}${opus ? ` · ${formatUsd(opus.monthlyTeamCostUsd)}/mo (Claude Opus 4.5)` : ''}.`,
      remediation:
        'Consolidate overlapping workspace rule files and move specialized guidance into on-demand SKILL.md files.',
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

  const allFindings = [
    ...fileResults.flatMap((f) => f.findings),
    ...workspaceFindings,
  ];

  let totalSecurityThreats = 0;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;

  for (const f of allFindings) {
    if (f.category === 'security') totalSecurityThreats++;
    if (f.severity === 'critical') criticalCount++;
    else if (f.severity === 'high') highCount++;
    else if (f.severity === 'medium') mediumCount++;
    else lowCount++;
  }

  const durationMs = Date.now() - startMs;

  return {
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
      publisher: PUBLISHER,
    },
    scannedAt: new Date().toISOString(),
    durationMs,
    rootDir,
    files: fileResults,
    workspaceFindings,
    findings: allFindings,
    fixes: fixesSummary,
    summary: {
      filesScanned: fileResults.length,
      totalFindings: allFindings.length,
      totalSecurityThreats,
      totalTokens,
      counts: {
        critical: criticalCount,
        high: highCount,
        medium: mediumCount,
        low: lowCount,
      },
    },
    aggregateCosts,
    links: LINKS,
  };
}

function shouldFailOn(findings, failOn) {
  if (!failOn || failOn === 'none') {
    return false;
  }
  const threshold = SEVERITY_RANK[failOn] ?? 0;
  if (threshold <= 0) {
    return false;
  }
  return findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold);
}

function toSarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function fingerprintFinding(finding) {
  const payload = `${finding.ruleId}|${finding.relPath}|${finding.span.line + 1}|${finding.span.character + 1}|${finding.matchedPreview}`;
  return crypto.createHash('sha256').update(payload).digest('hex').slice(0, 32);
}

function buildSarifReport(report) {
  const ruleIndexMap = new Map(RULE_DEFINITIONS.map((r, idx) => [r.code, idx]));

  const rules = RULE_DEFINITIONS.map((rule) => ({
    id: rule.code,
    name: rule.name,
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.shortDescription },
    helpUri: rule.helpUri,
    help: {
      text: `${rule.shortDescription}\n\nDocs: ${rule.helpUri}`,
      markdown: `${rule.shortDescription}\n\n[Webin AgentRules Guard Documentation](${rule.helpUri})`,
    },
    defaultConfiguration: {
      level: toSarifLevel(rule.defaultSeverity),
    },
    properties: {
      category: rule.category,
      severity: rule.defaultSeverity,
      tags: rule.tags,
      precision: 'high',
      'security-severity': rule.securitySeverity,
    },
  }));

  const results = report.findings.map((finding) => {
    const safeMessage = redactSecretsInText(finding.message);
    const safePreview = redactSecretsInText(finding.matchedPreview);
    const startLine = Math.max(1, finding.span.line + 1);
    const startColumn = Math.max(1, finding.span.character + 1);
    const endLine = Math.max(startLine, finding.span.endLine + 1);
    const endColumn = Math.max(
      endLine === startLine ? startColumn + 1 : 1,
      finding.span.endCharacter + 1
    );

    return {
      ruleId: finding.ruleId,
      ruleIndex: ruleIndexMap.get(finding.ruleId) ?? 0,
      level: toSarifLevel(finding.severity),
      message: {
        text: safeMessage,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: normalizePath(finding.relPath),
              uriBaseId: '%SRCROOT%',
            },
            region: {
              startLine,
              startColumn,
              endLine,
              endColumn,
            },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprintFinding(finding),
      },
      properties: {
        severity: finding.severity,
        category: finding.category,
        preview: safePreview,
      },
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AgentRules Guard (Webin Studio)',
            fullName: `${TOOL_NAME} CLI (${PUBLISHER})`,
            version: TOOL_VERSION,
            semanticVersion: TOOL_VERSION,
            organization: PUBLISHER,
            informationUri: LINKS.portal,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: report.scannedAt,
          },
        ],
        results,
        properties: {
          scannedFiles: report.summary.filesScanned,
          totalTokens: report.summary.totalTokens,
          totalSecurityThreats: report.summary.totalSecurityThreats,
          aggregateMonthlyCostsUsd: Object.fromEntries(
            report.aggregateCosts.map((c) => [c.modelId, Number(c.monthlyTeamCostUsd.toFixed(4))])
          ),
        },
      },
    ],
  };
}

function formatJsonReport(report) {
  return JSON.stringify(
    {
      schemaVersion: '1.1.0',
      tool: report.tool,
      scannedAt: report.scannedAt,
      durationMs: report.durationMs,
      summary: report.summary,
      fixes: report.fixes,
      files: report.files.map((f) => ({
        file: f.relPath,
        ruleKind: f.ruleKind,
        lineCount: f.lineCount,
        byteLength: f.byteLength,
        estimatedTokens: f.estimatedTokens,
        securityThreatCount: f.securityThreatCount,
        findingsCount: f.findings.length,
        modelCosts: f.modelCosts,
      })),
      findings: report.findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        category: f.category,
        file: f.relPath,
        line: f.span.line + 1,
        column: f.span.character + 1,
        endLine: f.span.endLine + 1,
        endColumn: f.span.endCharacter + 1,
        message: redactSecretsInText(f.message),
        remediation: f.remediation,
        preview: redactSecretsInText(f.matchedPreview),
        fixable: Boolean(
          f.quickFix &&
            (f.quickFix.kind === 'strip_invisible_unicode' || f.quickFix.kind === 'redact_secret')
        ),
      })),
      tokenBudget: {
        totalTokensPerTurn: report.summary.totalTokens,
        models: report.aggregateCosts,
      },
      links: LINKS,
    },
    null,
    2
  );
}

function escapeMarkdownCell(text) {
  return String(text || '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}

function formatMarkdownReport(report) {
  const { summary, findings, aggregateCosts, fixes } = report;
  const sonnet = aggregateCosts.find((m) => m.modelId === 'claude-sonnet-4.5') ?? aggregateCosts[0];
  const lines = [
    '<!-- webin-agent-rules-guard-report -->',
    `## 🛡️ ${TOOL_NAME} — AI Agent Rules Security & Token Audit`,
    '',
    '| Rule Files Scanned | Security Threats | Findings (C / H / M / L) | Always-Loaded Token Tax |',
    '| :---: | :---: | :---: | :--- |',
    `| **${summary.filesScanned}** | **${summary.totalSecurityThreats}** | 🔴 ${summary.counts.critical} · 🟠 ${summary.counts.high} · 🟡 ${summary.counts.medium} · 🔵 ${summary.counts.low} | **${summary.totalTokens.toLocaleString()} tok/turn** (~${formatUsd(sonnet?.monthlyTeamCostUsd ?? 0)}/mo Sonnet 4.5) |`,
    '',
  ];

  if (fixes.totalFixes > 0) {
    lines.push(
      `> ✨ **Auto-Fix Applied**: Modified **${fixes.filesModified}** file(s) — stripped **${fixes.invisibleSequencesStripped}** invisible Unicode sequence(s) (${fixes.invisibleCharsRemoved} char(s)) and redacted **${fixes.secretsRedacted}** hardcoded secret(s) to \`\${ENV_VAR}\`.`,
      ''
    );
  }

  if (summary.filesScanned === 0) {
    lines.push(
      'ℹ️ No AI agent instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `SKILL.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.windsurfrules`, `.clinerules`) were found.',
      ''
    );
  } else if (findings.length === 0) {
    lines.push(
      `✅ **All ${summary.filesScanned} AI agent rule file(s) passed cleanly!** Zero invisible BiDi backdoors, prompt injections, exfiltration patterns, or leaked credentials detected.`,
      ''
    );
  } else {
    lines.push('### Findings', '');
    lines.push('| Severity | Rule | Location | Message |');
    lines.push('| :--- | :--- | :--- | :--- |');
    for (const f of findings) {
      const badge =
        f.severity === 'critical'
          ? '🔴 **CRITICAL**'
          : f.severity === 'high'
            ? '🟠 **HIGH**'
            : f.severity === 'medium'
              ? '🟡 **MEDIUM**'
              : '🔵 **LOW**';
      lines.push(
        `| ${badge} | \`${f.ruleId}\` | \`${escapeMarkdownCell(f.relPath)}:${f.span.line + 1}\` | ${escapeMarkdownCell(redactSecretsInText(f.message))} |`
      );
    }
    lines.push('');
  }

  if (summary.totalTokens > 0) {
    lines.push(
      '### Always-Loaded Multi-Model Context Token Cost',
      '',
      '| Model | Provider | Cost / 1K Turns | Cached / 1K Turns | Est. Monthly Cost | Context % |',
      '| :--- | :--- | ---: | ---: | ---: | ---: |'
    );
    for (const c of aggregateCosts) {
      lines.push(
        `| ${c.label} | ${c.provider} | ${formatUsd(c.costPer1kTurnsUsd)} | ${formatUsd(c.cachedCostPer1kTurnsUsd)} | **${formatUsd(c.monthlyTeamCostUsd)}** | ${c.contextPercent}% |`
      );
    }
    lines.push('');
  }

  lines.push(
    '---',
    `<sub>Audited by **[${TOOL_NAME}](${LINKS.repo})** (${PUBLISHER}) · [VS Code / Cursor Extension](${LINKS.vscodeMarketplace}) · [Pro CLI/CI/IDE License ($29 one-time)](${LINKS.polarPro})</sub>`
  );

  return lines.join('\n');
}

function formatTerminalReport(report, options = {}) {
  const useColor = options.useColor ?? (Boolean(process.stdout.isTTY) && !process.env.NO_COLOR);
  const c = useColor
    ? {
        reset: '\x1b[0m',
        bold: '\x1b[1m',
        dim: '\x1b[2m',
        red: '\x1b[31m',
        green: '\x1b[32m',
        yellow: '\x1b[33m',
        blue: '\x1b[34m',
        cyan: '\x1b[36m',
        magenta: '\x1b[35m',
        bgRed: '\x1b[41m\x1b[37m',
      }
    : {
        reset: '',
        bold: '',
        dim: '',
        red: '',
        green: '',
        yellow: '',
        blue: '',
        cyan: '',
        magenta: '',
        bgRed: '',
      };

  const { summary, findings, aggregateCosts, fixes } = report;
  const sonnet = aggregateCosts.find((m) => m.modelId === 'claude-sonnet-4.5') ?? aggregateCosts[0];
  const opus = aggregateCosts.find((m) => m.modelId === 'claude-opus-4.5');
  const gpt5 = aggregateCosts.find((m) => m.modelId === 'gpt-5');
  const gemini = aggregateCosts.find((m) => m.modelId === 'gemini-2.5-pro');

  const statusText =
    summary.totalSecurityThreats === 0
      ? `${c.green}${c.bold}PASS (0 security threats)${c.reset}`
      : `${c.red}${c.bold}ALERT (${summary.totalSecurityThreats} security threat(s))${c.reset}`;

  const lines = [
    '',
    `${c.bold}${c.cyan}${TOOL_NAME} v${TOOL_VERSION}${c.reset} ${c.dim}— AI Agent Rules Security & Token FinOps Audit${c.reset}`,
    `${c.dim}${'─'.repeat(74)}${c.reset}`,
    `  Status        : ${statusText}`,
    `  Files Scanned : ${c.bold}${summary.filesScanned}${c.reset} rule file(s)`,
    `  Findings      : ${c.red}${summary.counts.critical} critical${c.reset} · ${c.yellow}${summary.counts.high} high${c.reset} · ${c.magenta}${summary.counts.medium} medium${c.reset} · ${c.blue}${summary.counts.low} low${c.reset}`,
    `  Token Tax     : ${c.bold}~${summary.totalTokens.toLocaleString()} tokens/turn${c.reset} ${c.dim}(Sonnet 4.5: ${formatUsd(sonnet?.monthlyTeamCostUsd ?? 0)}/mo · Opus 4.5: ${formatUsd(opus?.monthlyTeamCostUsd ?? 0)}/mo · GPT-5: ${formatUsd(gpt5?.monthlyTeamCostUsd ?? 0)}/mo · Gemini 2.5 Pro: ${formatUsd(gemini?.monthlyTeamCostUsd ?? 0)}/mo)${c.reset}`,
    `  Scan Time     : ${c.dim}${report.durationMs}ms${c.reset}`,
    '',
  ];

  if (fixes.enabled) {
    if (fixes.totalFixes > 0) {
      lines.push(
        `  ${c.green}${c.bold}✓ Auto-Fix Applied:${c.reset} Updated ${fixes.filesModified} file(s) — stripped ${fixes.invisibleSequencesStripped} invisible Unicode sequence(s) (${fixes.invisibleCharsRemoved} char(s)), redacted ${fixes.secretsRedacted} secret(s) to \${ENV_VAR}.`
      );
      for (const item of fixes.details) {
        lines.push(`    ${c.dim}- [${item.ruleId}] ${item.file}: ${item.summary}${c.reset}`);
      }
      lines.push('');
    } else {
      lines.push(`  ${c.dim}Auto-Fix: No fixable ARG-001 invisible Unicode or ARG-004 secrets found.${c.reset}`, '');
    }
  }

  if (summary.filesScanned === 0) {
    lines.push(`  ${c.dim}No AI agent rule files found under ${report.rootDir}.${c.reset}`, '');
  } else if (findings.length === 0) {
    lines.push(
      `  ${c.green}${c.bold}✓ Clean!${c.reset} All ${summary.filesScanned} AI agent rule file(s) passed security & FinOps checks.`,
      ''
    );
  } else {
    for (const f of findings) {
      const sevLabel =
        f.severity === 'critical'
          ? `${c.bgRed} CRITICAL ${c.reset}`
          : f.severity === 'high'
            ? `${c.red}${c.bold}HIGH${c.reset}`
            : f.severity === 'medium'
              ? `${c.yellow}${c.bold}MEDIUM${c.reset}`
              : `${c.blue}LOW${c.reset}`;

      lines.push(
        `  ${sevLabel} ${c.bold}[${f.ruleId}]${c.reset} ${c.cyan}${f.relPath}:${f.span.line + 1}:${f.span.character + 1}${c.reset}`,
        `    ${redactSecretsInText(f.message)}`,
        `    ${c.dim}Fix: ${f.remediation}${c.reset}`,
        ''
      );
    }

    const fixableCount = findings.filter(
      (f) =>
        f.quickFix &&
        (f.quickFix.kind === 'strip_invisible_unicode' || f.quickFix.kind === 'redact_secret')
    ).length;
    if (fixableCount > 0 && !fixes.enabled) {
      lines.push(
        `  ${c.yellow}${c.bold}Tip:${c.reset} Run with ${c.cyan}--fix${c.reset} to safely strip invisible Unicode backdoors and redact ${fixableCount} fixable issue(s) to \${ENV_VAR}.`,
        ''
      );
    }
  }

  lines.push(
    `${c.dim}${'─'.repeat(74)}${c.reset}`,
    `${c.dim}VS Code / Cursor Extension : ${LINKS.vscodeMarketplace}${c.reset}`,
    `${c.dim}Pro CLI / CI / IDE ($29)   : ${LINKS.polarPro}${c.reset}`,
    ''
  );

  return lines.join('\n');
}

function writeGitHubOutputs(report, sarifPath) {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (outputPath) {
    const entries = [
      `findings-count=${report.summary.totalFindings}`,
      `critical-count=${report.summary.counts.critical}`,
      `high-count=${report.summary.counts.high}`,
      `total-tokens=${report.summary.totalTokens}`,
      `sarif-path=${sarifPath ? normalizePath(sarifPath) : ''}`,
    ];
    fs.appendFileSync(outputPath, entries.join('\n') + '\n', 'utf8');
  }

  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    fs.appendFileSync(summaryPath, formatMarkdownReport(report) + '\n\n', 'utf8');
  }
}

function printHelp() {
  const help = `
${TOOL_NAME} v${TOOL_VERSION} — AI Agent Rules Security & Token FinOps CLI (${PUBLISHER})

Scans AGENTS.md, CLAUDE.md, .cursorrules, .cursor/rules/*.mdc, SKILL.md, GEMINI.md,
.github/copilot-instructions.md, .windsurfrules, .clinerules, and .agents/**/*.md
for 8 deterministic security & FinOps rules (ARG-001 through ARG-008).

Usage:
  npx github:webinstudio-plugins/webin-agent-rules-guard [path] [options]

Options:
  --fix                              Strip invisible BiDi/zero-width/Tag Unicode (ARG-001) &
                                     replace hardcoded secrets (ARG-004) with \${ENV_VAR}
  --sarif <path>                     Write SARIF 2.1.0 report for GitHub Code Scanning
  --json                             Emit machine-readable JSON audit report to stdout
  --markdown, --md                   Emit Markdown summary table to stdout
  --fail-on <level>                  Exit code 1 on findings >= level:
                                     critical | high | medium | low | none (default: none)
  --file-token-threshold <number>    Per-file ARG-008 token threshold (default: 3000)
  --workspace-token-threshold <num>  Workspace ARG-008 token threshold (default: 8000)
  --team-size <number>               Developers for monthly FinOps projection (default: 1)
  --turns-per-day <number>           LLM turns/dev/workday for cost projection (default: 60)
  --github-output                    Write Action outputs to GITHUB_OUTPUT & step summary
  --no-color                         Disable ANSI terminal colors
  -v, --version                      Print CLI version
  -h, --help                         Print this help message

Examples:
  npx github:webinstudio-plugins/webin-agent-rules-guard .
  npx github:webinstudio-plugins/webin-agent-rules-guard . --fix
  npx github:webinstudio-plugins/webin-agent-rules-guard . --fail-on high --sarif agent-rules.sarif
  npx github:webinstudio-plugins/webin-agent-rules-guard AGENTS.md --json

Links:
  VS Code / Cursor Extension : ${LINKS.vscodeMarketplace}
  Pro CLI / CI / IDE ($29)   : ${LINKS.polarPro}
  GitHub Action & Docs       : ${LINKS.repo}
`.trimStart();
  process.stdout.write(help);
}

function parsePositiveInt(raw, flagName, minValue = 1) {
  const num = Number(raw);
  if (!Number.isFinite(num) || num < minValue) {
    throw new Error(`Invalid value for ${flagName} (expected integer >= ${minValue}).`);
  }
  return Math.round(num);
}

function parseArgs(argv) {
  const opts = {
    targetPath: '.',
    fix: false,
    json: false,
    markdown: false,
    sarifPath: null,
    failOn: 'none',
    fileTokenThreshold: DEFAULT_FILE_TOKEN_THRESHOLD,
    workspaceTokenThreshold: DEFAULT_WORKSPACE_TOKEN_THRESHOLD,
    teamSize: DEFAULT_TEAM_SIZE,
    turnsPerDay: DEFAULT_TURNS_PER_DAY,
    githubOutput: false,
    noColor: false,
    help: false,
    version: false,
  };

  let positionalSet = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];

    if (arg === '-h' || arg === '--help') {
      opts.help = true;
      continue;
    }
    if (arg === '-v' || arg === '--version') {
      opts.version = true;
      continue;
    }
    if (arg === '--fix') {
      opts.fix = true;
      continue;
    }
    if (arg === '--json') {
      opts.json = true;
      continue;
    }
    if (arg === '--markdown' || arg === '--md') {
      opts.markdown = true;
      continue;
    }
    if (arg === '--github-output') {
      opts.githubOutput = true;
      continue;
    }
    if (arg === '--no-color') {
      opts.noColor = true;
      continue;
    }

    if (arg === '--sarif') {
      const next = argv[++i];
      if (!next || next.startsWith('-')) {
        throw new Error('Missing file path for --sarif <path>.');
      }
      opts.sarifPath = next;
      continue;
    }
    if (arg.startsWith('--sarif=')) {
      const val = arg.slice('--sarif='.length).trim();
      if (!val) throw new Error('Missing file path for --sarif=<path>.');
      opts.sarifPath = val;
      continue;
    }

    if (arg === '--fail-on') {
      const next = argv[++i];
      if (!next) {
        throw new Error('Missing severity level for --fail-on <critical|high|medium|low|none>.');
      }
      opts.failOn = next.toLowerCase();
      continue;
    }
    if (arg.startsWith('--fail-on=')) {
      opts.failOn = arg.slice('--fail-on='.length).trim().toLowerCase();
      continue;
    }

    if (arg === '--file-token-threshold') {
      opts.fileTokenThreshold = parsePositiveInt(argv[++i], '--file-token-threshold', 50);
      continue;
    }
    if (arg.startsWith('--file-token-threshold=')) {
      opts.fileTokenThreshold = parsePositiveInt(
        arg.slice('--file-token-threshold='.length),
        '--file-token-threshold',
        50
      );
      continue;
    }

    if (arg === '--workspace-token-threshold') {
      opts.workspaceTokenThreshold = parsePositiveInt(argv[++i], '--workspace-token-threshold', 50);
      continue;
    }
    if (arg.startsWith('--workspace-token-threshold=')) {
      opts.workspaceTokenThreshold = parsePositiveInt(
        arg.slice('--workspace-token-threshold='.length),
        '--workspace-token-threshold',
        50
      );
      continue;
    }

    if (arg === '--team-size') {
      opts.teamSize = parsePositiveInt(argv[++i], '--team-size', 1);
      continue;
    }
    if (arg.startsWith('--team-size=')) {
      opts.teamSize = parsePositiveInt(arg.slice('--team-size='.length), '--team-size', 1);
      continue;
    }

    if (arg === '--turns-per-day') {
      opts.turnsPerDay = parsePositiveInt(argv[++i], '--turns-per-day', 1);
      continue;
    }
    if (arg.startsWith('--turns-per-day=')) {
      opts.turnsPerDay = parsePositiveInt(
        arg.slice('--turns-per-day='.length),
        '--turns-per-day',
        1
      );
      continue;
    }

    if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}. Run with --help for usage.`);
    }

    if (!positionalSet) {
      opts.targetPath = arg;
      positionalSet = true;
    } else {
      throw new Error(`Unexpected extra positional argument: ${arg}`);
    }
  }

  if (!VALID_FAIL_ON.has(opts.failOn)) {
    throw new Error(
      `Invalid --fail-on severity "${opts.failOn}". Expected one of: critical, high, medium, low, none.`
    );
  }

  if (opts.json && opts.markdown) {
    throw new Error('Cannot combine --json and --markdown simultaneously. Choose one stdout format.');
  }

  return opts;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(2);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }

  if (opts.version) {
    process.stdout.write(`${TOOL_VERSION}\n`);
    process.exit(0);
  }

  let report;
  try {
    report = scanRepository(opts.targetPath, {
      fix: opts.fix,
      fileTokenThreshold: opts.fileTokenThreshold,
      workspaceTokenThreshold: opts.workspaceTokenThreshold,
      teamSize: opts.teamSize,
      turnsPerDay: opts.turnsPerDay,
    });
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(2);
  }

  if (opts.sarifPath) {
    const absSarif = path.resolve(opts.sarifPath);
    fs.mkdirSync(path.dirname(absSarif), { recursive: true });
    fs.writeFileSync(absSarif, JSON.stringify(buildSarifReport(report), null, 2) + '\n', 'utf8');
  }

  if (opts.githubOutput) {
    writeGitHubOutputs(report, opts.sarifPath);
  }

  if (opts.json) {
    process.stdout.write(formatJsonReport(report) + '\n');
  } else if (opts.markdown) {
    process.stdout.write(formatMarkdownReport(report) + '\n');
  } else {
    const terminalText = formatTerminalReport(report, {
      useColor: !opts.noColor && Boolean(process.stdout.isTTY) && !process.env.NO_COLOR,
    });
    process.stdout.write(terminalText);
    if (opts.sarifPath) {
      process.stdout.write(`  SARIF 2.1.0 report written to: ${opts.sarifPath}\n\n`);
    }
  }

  if (shouldFailOn(report.findings, opts.failOn)) {
    process.exit(1);
  }
}

main();
