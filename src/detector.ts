const EXACT_TARGET_FILENAMES = new Set<string>([
  'agents.md',
  'claude.md',
  'skill.md',
  'gemini.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
]);

const IGNORED_PATH_SEGMENTS = new Set<string>([
  'node_modules',
  '.git',
  'dist',
  'out',
  'build',
  '.next',
  '.venv',
  'venv',
  'target',
]);

export const WORKSPACE_RULE_GLOB =
  '**/{AGENTS.md,agents.md,CLAUDE.md,claude.md,SKILL.md,skill.md,GEMINI.md,gemini.md,.cursorrules,.windsurfrules,.clinerules}';

export const WORKSPACE_CURSOR_RULES_GLOB = '**/.cursor/rules/**/*.mdc';
export const WORKSPACE_COPILOT_GLOB = '**/.github/copilot-instructions.md';
export const WORKSPACE_AGENTS_DIR_GLOB = '**/.agents/**/*.md';

export const WORKSPACE_EXCLUDE_GLOB =
  '**/{node_modules,.git,dist,out,build,.next,.venv,venv,target}/**';

export const KNOWN_WORKSPACE_RULE_PATHS = [
  'AGENTS.md',
  'CLAUDE.md',
  'SKILL.md',
  'GEMINI.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  '.github/copilot-instructions.md',
] as const;

export function normalizePath(filePath: string): string {
  return filePath.replace(/\\/g, '/');
}

export function isIgnoredPath(filePath: string): boolean {
  const segments = normalizePath(filePath).toLowerCase().split('/');
  for (let i = 0; i < segments.length - 1; i++) {
    if (IGNORED_PATH_SEGMENTS.has(segments[i])) {
      return true;
    }
  }
  return false;
}

/**
 * Returns true if the given file path is a supported AI coding agent instruction / rule file.
 */
export function isTargetRuleFile(filePath: string): boolean {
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
    (normalized.endsWith('/.github/copilot-instructions.md') ||
      normalized === '.github/copilot-instructions.md')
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

export function classifyRuleFileKind(filePath: string): string {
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
