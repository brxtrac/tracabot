// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * TracaBot zero-PII fallback scam reasoner.
 *
 * Standalone, dependency-free ESM module that decides when a message should
 * be escalated to an LLM scam reviewer, scrubs all personal data before any
 * prompt is built, validates the LLM reply, and merges a corroborated verdict
 * back into a risk object without ever inventing concrete signals.
 */

import { buildSafeDomainSet, isSafeHostname, normalizeExactHostname } from './campaign-detector.js';

export const SCAM_REASONER_VERSION = 'tracabot-fallback-scam-reasoner-v1';

const MAX_SCRUB_LENGTH = 800;

const PROMO_CUE_RE = /[$€£¥₹%+]|\b(?:usdt|btc|eth|vip|roi|bonus|promo|signal|airdrop|casino|wallet|dm)\b/i;
const NARROW_PROMO_CUE_RE = /[$€£¥₹%+]|\b(?:usdt|btc|eth|vip|roi|bonus|promo)\b/i;
const NON_LATIN_RE = /[Ѐ-ӿ؀-ۿऀ-ॿ฀-๿぀-ヿ一-鿿가-힯Ͱ-Ͽ]/u;
const AT_MENTION_RE = /@[A-Za-z0-9_]{3,32}\b/;

const SCAM_TYPES = [
  'phishing',
  'giveaway',
  'investment_scam',
  'gambling_promotion',
  'crypto_recovery',
  'trading_solicitation',
  'impersonation',
  'coordinated_campaign',
  'other',
  'unknown',
];

const SWM_PATTERN_EVENT_TYPES = new Set(['ban_executed', 'review_upheld', 'fraud_campaign']);
const PUBLIC_PATTERN_FIELDS = ['scam_type', 'pattern', 'type', 'category'];

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function asObject(value) {
  return value && typeof value === 'object' ? value : {};
}

function toText(value) {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return '';
  try {
    return String(value);
  } catch {
    return '';
  }
}

function truncateText(value, maxLength) {
  const text = toText(value);
  if (text.length <= maxLength) return text;
  let cut = text.slice(0, maxLength);
  const lastCode = cut.charCodeAt(cut.length - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) cut = cut.slice(0, -1);
  return cut;
}

export function scrubTextForLlm(text = '') {
  let out = toText(text).replace(/\s+/g, ' ').trim();
  if (!out) return '';

  out = out.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[redacted-email]');
  out = out.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, '[redacted-token]');
  out = out.replace(/\bsk-[A-Za-z0-9_-]{8,}/g, '[redacted-token]');
  out = out.replace(/\bghp_[A-Za-z0-9_]{8,}/g, '[redacted-token]');
  out = out.replace(/(?<![A-Za-z0-9])\+?\d[\d\s().-]{5,}\d(?![A-Za-z0-9])/g, (match) => {
    const digits = (match.match(/\d/g) || []).length;
    return digits >= 7 ? '[redacted-phone]' : match;
  });
  out = out.replace(/@[A-Za-z0-9_]{3,32}\b/g, '[redacted-user]');

  if (out.length > MAX_SCRUB_LENGTH) {
    out = out.slice(0, MAX_SCRUB_LENGTH);
    const lastCode = out.charCodeAt(out.length - 1);
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) out = out.slice(0, -1);
    out = out.replace(/\s+$/, '');
  }
  return out;
}

export function extractStructuralSuspicion({ text = '', message = {}, risk = {}, campaignMatch = null, indicators = null, safeDomains = [] } = {}) {
  const safeText = toText(text);
  const msg = asObject(message);
  const r = asObject(risk);
  const ind = asObject(indicators);
  const camp = campaignMatch && typeof campaignMatch === 'object' ? campaignMatch : null;
  const safeSet = buildSafeDomainSet(safeDomains);
  const nonSafeRiskDomains = asArray(r.domains)
    .map((host) => normalizeExactHostname(host))
    .filter((host) => host && !isSafeHostname(host, safeSet));

  const hasNonSafeDomain =
    (ind.domains?.length || 0) > 0 || (ind.exactHostnames?.length || 0) > 0 || nonSafeRiskDomains.length > 0;
  const hasTelegramTarget =
    (ind.telegramTargets?.length || 0) > 0 ||
    (ind.telegramTargetRefs?.length || 0) > 0 ||
    (r.telegram_targets?.length || 0) > 0;
  const hasWallet = (ind.wallets?.length || 0) > 0 || (r.wallets?.length || 0) > 0;
  const hasHiddenTextLink = Boolean(
    [...asArray(msg.entities), ...asArray(msg.caption_entities)].some(
      (entity) => typeof entity?.url === 'string' && entity.url.trim()
    )
  );
  const hasAtMention = AT_MENTION_RE.test(safeText);
  const hasSwmPartialHit = Boolean(camp?.bestMatch || r.dkg_backed || (r.dkg_evidence?.length || 0) > 0);
  const hasMediaCaption = Boolean((msg.photo || msg.document) && toText(msg.caption).trim().length >= 15);
  const isForwardedPromo = Boolean(
    (msg.forward_from || msg.forward_from_chat || msg.forward_sender_name) &&
      (hasNonSafeDomain || hasTelegramTarget || hasWallet || hasHiddenTextLink)
  );
  const hasNonLatin = NON_LATIN_RE.test(safeText);

  const concreteCorroborators = [];
  if (hasNonSafeDomain) concreteCorroborators.push('external_domain');
  if (hasTelegramTarget) concreteCorroborators.push('telegram_target');
  if (hasWallet) concreteCorroborators.push('wallet_address');
  if (hasHiddenTextLink) concreteCorroborators.push('hidden_text_link');
  if (hasSwmPartialHit) concreteCorroborators.push('swm_or_campaign_match');
  if (isForwardedPromo) concreteCorroborators.push('forwarded_promo');

  const triggerSignals = [...concreteCorroborators];
  if ((hasAtMention || hasMediaCaption) && PROMO_CUE_RE.test(safeText)) {
    triggerSignals.push('mention_or_caption_promo');
  }
  if (
    hasNonLatin &&
    (concreteCorroborators.length > 0 || hasAtMention || hasMediaCaption || NARROW_PROMO_CUE_RE.test(safeText))
  ) {
    triggerSignals.push('non_latin_with_promo_cue');
  }

  return {
    hasNonSafeDomain,
    hasTelegramTarget,
    hasWallet,
    hasHiddenTextLink,
    hasAtMention,
    isForwardedPromo,
    hasMediaCaption,
    hasSwmPartialHit,
    hasNonLatin,
    concreteCorroborators,
    triggerSignals,
  };
}

export function shouldInvokeFallbackLlmReasoner({
  text = '',
  message = {},
  risk = {},
  campaignMatch = null,
  indicators = null,
  policy = {},
  config = {},
  llmStatus = null,
} = {}) {
  const structural = extractStructuralSuspicion({ text, message, risk, campaignMatch, indicators });
  const cfg = asObject(config);
  const pol = asObject(policy);
  const r = asObject(risk);
  const trimmed = toText(text).trim();

  if (cfg.llmScamReasoning !== true) {
    return { invoke: false, reason: 'disabled', structural };
  }
  if (!llmStatus?.enabled) {
    return { invoke: false, reason: 'llm_not_enabled', structural };
  }
  if (r.warning_context === true) {
    return { invoke: false, reason: 'warning_context', structural };
  }
  if (campaignMatch?.confirmedMatch?.status === 'confirmed_campaign') {
    return { invoke: false, reason: 'already_confirmed_campaign', structural };
  }

  const banThreshold = Number(pol.banThreshold || cfg.banThreshold || 85);
  const actionThreshold = Number(pol.actionThreshold || cfg.actionThreshold || 85);
  const confidence = Number(r.confidence || 0);

  if (
    r.is_scam === true &&
    confidence >= banThreshold &&
    (r.dkg_backed || Number(r.concrete_signal_count || 0) >= 3)
  ) {
    return { invoke: false, reason: 'already_decisive_scam', structural };
  }
  if (!trimmed || trimmed.length < 12) {
    return { invoke: false, reason: 'too_short', structural };
  }
  if (structural.triggerSignals.length > 0) {
    return { invoke: true, reason: 'structural_suspicion', structural };
  }
  if (confidence >= 25 && confidence < actionThreshold) {
    return { invoke: true, reason: 'ambiguous_risk_score', structural };
  }
  return { invoke: false, reason: 'benign_no_trigger', structural };
}

export function buildSanitizedSwmContextSummary({ swmSummary = null, campaignMatch = null, localEvents = [] } = {}) {
  const swm = asObject(swmSummary);
  const events = asArray(localEvents);
  const counts = new Map();

  for (const event of events) {
    if (!event || typeof event !== 'object') continue;
    if (!SWM_PATTERN_EVENT_TYPES.has(event.event_type)) continue;
    const payload = asObject(event.payload);

    let label = '';
    for (const field of PUBLIC_PATTERN_FIELDS) {
      const candidate = event[field] ?? payload[field];
      if (typeof candidate === 'string' && candidate.trim()) {
        label = candidate.trim().replace(/\s+/g, ' ');
        break;
      }
    }
    if (label) counts.set(label, (counts.get(label) || 0) + 1);

    for (const pattern of asArray(payload.patterns)) {
      if (typeof pattern === 'string' && pattern.trim()) {
        const cleanPattern = pattern.trim().replace(/\s+/g, ' ');
        counts.set(cleanPattern, (counts.get(cleanPattern) || 0) + 1);
      }
    }
  }

  const topPatterns = Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([label]) => label);

  let suspectedMatch = null;
  const best = campaignMatch?.bestMatch;
  if (best) {
    suspectedMatch = {
      status: best.status || 'suspected_campaign',
      indicatorType: best.indicatorType || '',
      distinctActorCount: Number(best.distinctActorCount || 0),
      confidence: Number(best.confidence || 0),
    };
  }

  return {
    swm: {
      banCount: Number(swm.banCount || 0),
      upheldCount: Number(swm.upheldCount || 0),
      campaignCount: Number(swm.campaignCount || 0),
      distinctBannedActors: Number(swm.distinctBannedActors || 0),
      repeatedAliasClusters: Number(swm.repeatedAliasClusters || 0),
    },
    topPatterns,
    suspectedMatch,
  };
}

export function parseLlmScamVerdict(rawText = '') {
  const raw = toText(rawText).replace(/```(?:json)?/gi, ' ').replace(/```/g, ' ');
  let parsed = null;
  for (let start = raw.indexOf('{'); start !== -1; start = raw.indexOf('{', start + 1)) {
    for (let end = start + 1; end < raw.length; end += 1) {
      if (raw[end] !== '}') continue;
      try {
        const candidate = JSON.parse(raw.slice(start, end + 1));
        if (candidate && typeof candidate === 'object' && !Array.isArray(candidate) && typeof candidate.is_scam === 'boolean') {
          parsed = candidate;
          break;
        }
      } catch {
        // Keep scanning for the first parsable verdict JSON object.
      }
    }
    if (parsed) break;
  }

  if (!parsed) return null;

  const confidence = Number(parsed.confidence);
  if (!Number.isFinite(confidence)) return null;

  let scamType = typeof parsed.scam_type === 'string' ? parsed.scam_type : '';
  if (!SCAM_TYPES.includes(scamType)) {
    scamType = parsed.is_scam ? 'other' : 'unknown';
  }

  return {
    is_scam: parsed.is_scam,
    confidence: Math.min(99, Math.max(0, confidence)),
    scam_type: scamType,
    english_summary: truncateText(parsed.english_summary, 220),
    matches_swm_pattern: Boolean(parsed.matches_swm_pattern),
    reasoning: truncateText(parsed.reasoning, 260),
  };
}

export function createFallbackLlmRateLimiter({ maxPerMinute = 10 } = {}) {
  const timestamps = [];
  const limit = Math.max(1, Number(maxPerMinute) || 10);

  return {
    allow(now = Date.now()) {
      const cutoff = now - 60000;
      while (timestamps.length > 0 && timestamps[0] <= cutoff) {
        timestamps.shift();
      }
      if (timestamps.length >= limit) return false;
      timestamps.push(now);
      return true;
    },
  };
}

export async function reasonScamWithFallbackLlm({
  llm,
  text = '',
  message = {},
  risk = {},
  campaignMatch = null,
  indicators = null,
  swmSummary = null,
  localEvents = [],
  policy = {},
  config = {},
  rateLimiter = null,
} = {}) {
  const cfg = asObject(config);
  const llmStatus = llm?.status?.();
  const gate = shouldInvokeFallbackLlmReasoner({
    text,
    message,
    risk,
    campaignMatch,
    indicators,
    policy,
    config,
    llmStatus,
  });

  if (!gate.invoke) {
    return { ok: false, skipped: true, reason: gate.reason, structural: gate.structural };
  }

  if (rateLimiter) {
    let allowed = false;
    try {
      allowed = Boolean(rateLimiter.allow());
    } catch {
      allowed = false;
    }
    if (!allowed) {
      return { ok: false, skipped: true, reason: 'rate_limited', structural: gate.structural };
    }
  }

  const scrubbed = scrubTextForLlm(text);
  const context = buildSanitizedSwmContextSummary({ swmSummary, campaignMatch, localEvents });
  let contextJson = '{}';
  try {
    contextJson = JSON.stringify(context) || '{}';
  } catch {
    contextJson = '{}';
  }

  const system = [
    'You are a scam-risk reviewer for a community moderation bot.',
    'Review only the supplied message text and aggregated pattern context.',
    'Return PURE JSON only (no markdown, no prose) with exactly these keys:',
    '{"is_scam": boolean, "confidence": 0-99, "scam_type": string, "english_summary": string, "matches_swm_pattern": boolean, "reasoning": string}.',
    'Rules:',
    '- confidence is a number from 0 to 99 where higher means more likely a scam.',
    '- scam_type must be one of: phishing, giveaway, investment_scam, gambling_promotion, crypto_recovery, trading_solicitation, impersonation, coordinated_campaign, other, unknown.',
    '- english_summary must be a short English summary (max 220 chars).',
    '- reasoning must be short (max 260 chars).',
    '- matches_swm_pattern is true only when the message matches the supplied pattern context.',
    '- Foreign-language messages asking normal community/OriginTrail/DKG/TRAC/wallet questions are NOT scams.',
    '- Do not infer a scam from a foreign script alone; require concrete scam cues.',
  ].join(' ');

  const user = ['MESSAGE_TEXT:', scrubbed, '', 'CONTEXT_JSON:', contextJson].join('\n');

  if (typeof llm?.complete !== 'function') {
    return {
      ok: false,
      skipped: false,
      reason: 'invalid_llm_output',
      error: 'llm_unavailable',
      structural: gate.structural,
    };
  }

  let res = null;
  try {
    res = await llm.complete({
      system,
      user,
      maxTokens: Math.max(Number(cfg.llmMaxTokens) || 220, 1024),
      reasoningEffort: cfg.llmReasoningEffort || 'low',
      temperature: 0.1,
    });
  } catch (error) {
    return {
      ok: false,
      skipped: false,
      reason: 'invalid_llm_output',
      error: error?.message ? String(error.message) : 'llm_error',
      structural: gate.structural,
    };
  }

  const verdict = parseLlmScamVerdict(res?.text || '');
  if (!res?.ok || !verdict) {
    return {
      ok: false,
      skipped: false,
      reason: 'invalid_llm_output',
      error: res?.error || 'unparseable_json',
      structural: gate.structural,
    };
  }

  return {
    ok: true,
    skipped: false,
    verdict,
    structural: gate.structural,
    model: res.model || '',
    provider: res.provider || '',
  };
}

export function mergeLlmFallbackVerdict({ risk = {}, llmOutcome = null, config = {} } = {}) {
  if (!llmOutcome?.ok || !llmOutcome.verdict) return risk;

  const base = asObject(risk);
  const verdict = llmOutcome.verdict;

  if (verdict.is_scam !== true) {
    return {
      ...base,
      llm_fallback_used: true,
      llm_corroborated: false,
      llm_is_scam: false,
      llm_confidence: verdict.confidence,
      llm_english_summary: verdict.english_summary,
      llm_reasoning: verdict.reasoning,
    };
  }

  const cfg = asObject(config);
  const rawMin = Number(cfg.llmScamReasoningMinConfidence || 85);
  const minConf = Math.max(70, Math.min(100, Number.isFinite(rawMin) ? rawMin : 85));
  const corroborators = asArray(llmOutcome.structural?.concreteCorroborators);
  const strongCorroboration = corroborators.length >= 2
    || corroborators.includes('wallet_address')
    || corroborators.includes('swm_or_campaign_match')
    || corroborators.includes('hidden_text_link')
    || (corroborators.length >= 1 && (
      Number(base.confidence || 0) >= 40
      || base.has_hard_scam_signal === true
      || llmOutcome.structural?.hasNonLatin === true
    ));
  const corroborated =
    verdict.confidence >= minConf && strongCorroboration && base.warning_context !== true;
  const evidence = asArray(base.evidence);

  if (!corroborated) {
    const capped = Math.max(Number(base.confidence || 0), Math.min(verdict.confidence, 84));
    return {
      ...base,
      is_scam: Boolean(base.is_scam),
      confidence: capped,
      llm_fallback_used: true,
      llm_corroborated: false,
      llm_is_scam: true,
      llm_confidence: verdict.confidence,
      llm_english_summary: verdict.english_summary,
      llm_reasoning: verdict.reasoning,
      evidence: [
        ...evidence,
        `Fallback LLM review note (${verdict.confidence}%): ${verdict.english_summary}`,
      ],
    };
  }

  return {
    ...base,
    is_scam: true,
    confidence: Math.max(Number(base.confidence || 0), verdict.confidence),
    scam_type:
      !base.scam_type || base.scam_type === 'unknown' || base.scam_type === 'other'
        ? verdict.scam_type
        : base.scam_type,
    concrete_signal_count: Math.max(Number(base.concrete_signal_count || 0), corroborators.length),
    llm_fallback_used: true,
    llm_corroborated: true,
    llm_is_scam: true,
    llm_confidence: verdict.confidence,
    llm_english_summary: verdict.english_summary,
    llm_reasoning: verdict.reasoning,
    evidence: [
      ...evidence,
      `Fallback LLM scam assessment (${verdict.confidence}%): ${verdict.english_summary}`,
      `Corroborated by: ${corroborators.join(', ')}`,
    ],
  };
}
