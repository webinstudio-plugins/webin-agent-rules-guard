import {
  CostProjectionOptions,
  ModelCostEstimate,
  ModelPricing,
  WorkspaceAuditSummary,
} from './types';

export const MODEL_PRICING_TABLE: readonly ModelPricing[] = [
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
] as const;

/**
 * Deterministic Markdown/code-aware BPE token estimator (zero native dependencies).
 * Calibrated for Claude, GPT-5 (o200k_base), and Gemini SentencePiece tokenizers.
 */
export function estimateTokens(text: string): number {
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

export function calculateModelCosts(
  tokens: number,
  options: CostProjectionOptions = {}
): ModelCostEstimate[] {
  const turnsPerDay = Math.max(1, options.turnsPerDay ?? 60);
  const workdaysPerMonth = Math.max(1, options.workdaysPerMonth ?? 22);
  const teamSize = Math.max(1, options.teamSize ?? 1);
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

export function formatUsd(amount: number): string {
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

export function formatCompactTokens(tokens: number): string {
  if (tokens >= 10_000) {
    return `${(tokens / 1000).toFixed(1)}k tok`;
  }
  if (tokens >= 1_000) {
    return `${(tokens / 1000).toFixed(1)}k tok`;
  }
  return `${tokens} tok`;
}

export function formatStatusBarMetric(summary: WorkspaceAuditSummary): string {
  const tokLabel = formatCompactTokens(summary.totalTokens);
  const threats = summary.totalSecurityThreats;

  if (threats > 0) {
    const threatLabel = threats === 1 ? '1 threat!' : `${threats} threats!`;
    return `$(warning) AgentRules: ${threatLabel} · ${tokLabel}`;
  }

  return `$(shield) AgentRules: 0 threats · ${tokLabel}`;
}
