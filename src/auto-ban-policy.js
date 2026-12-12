// SPDX-License-Identifier: GPL-3.0-or-later

import { buildSafeDomainSet, isSafeHostname, normalizeExactHostname } from './campaign-detector.js';

export const AUTO_BAN_POLICY_VERSION = 'tracabot-autonomous-enforcement-v1';

const NUMERIC_ID_RE = /^\d{4,24}$/;

const HARD_SCAM_PATTERNS = new Set([
  'seed-phrase-theft',
  'wallet-drain',
  'fake-airdrop',
  'gambling-promotion',
  'crypto-recovery-scam',
  'trading-bot-solicitation',
  'investment-testimonial',
  'coordinated-scam-campaign'
]);

function hasHardScamSignal(risk = {}) {
  if (risk?.has_hard_scam_signal === true) return true;
  if (risk?.has_hard_scam_signal === false) return false;
  const patterns = Array.isArray(risk?.patterns) ? risk.patterns : [];
  if (patterns.some((p) => HARD_SCAM_PATTERNS.has(String(p || '').toLowerCase()))) return true;
  const evidence = (Array.isArray(risk?.evidence) ? risk.evidence : []).join('\n');
  return /Explicit seed-phrase|Crypto lure terms|High-confidence gambling bonus|Crypto funds-recovery|Trading-bot\/forex|Investment-profit testimonial|Multilingual scam offer|changed identity after joining|resembles configured admin|Identity impersonation indicators/i.test(evidence);
}

function hasExternalSuspectedCorroboration(cluster = null) {
  if (!cluster || cluster.status !== 'suspected_campaign') return false;
  if (cluster.localWaveOnly === true) return false;
  if (
    Number(cluster.dkgRootCount || 0) > 0
    || Number(cluster.adminVerifiedCount || 0) > 0
    || Number(cluster.creatorVerifiedCount || 0) > 0
    || Number(cluster.banHistoryActorCount || 0) > 0
    || Number(cluster.distinctActorCount || 0) >= 2
  ) {
    return true;
  }
  const roots = Array.isArray(cluster.evidenceRootIds) ? cluster.evidenceRootIds : [];
  return roots.some((id) => id && !String(id).startsWith('wave:'));
}

function chatAllowed(chatId = '', allowedChatIds = []) {
  const list = Array.isArray(allowedChatIds) ? allowedChatIds.map(String).filter(Boolean) : [];
  if (!list.length) return true;
  return list.includes(String(chatId || ''));
}

function inferredConcreteSignalCount(risk = {}) {
  if (Number.isFinite(Number(risk.concrete_signal_count))) {
    return Number(risk.concrete_signal_count);
  }
  let count = 0;
  const patterns = Array.isArray(risk.patterns) ? risk.patterns : [];
  const evidence = Array.isArray(risk.evidence) ? risk.evidence : [];
  count += patterns.length;
  if (count === 0 && evidence.length) {
    count = evidence.filter((line) => !/DKG|Active watchlist/i.test(String(line))).length;
  }
  return count;
}

/**
 * Deterministic fail-closed decision engine for autonomous scam campaign and
 * corroborated active-scam enforcement. Name-only, LLM-only, warning/quoted
 * context, uncorroborated single bans, and overridden/protected accounts never ban.
 */
export function evaluateAutonomousEnforcement({
  target = {},
  text = '',
  risk = {},
  campaignMatch = null,
  policy = {},
  chatId = '',
  now = Date.now()
} = {}) {
  void text;
  void now;
  const base = {
    policyVersion: AUTO_BAN_POLICY_VERSION,
    action: 'observe',
    deleteMessages: false,
    reason: '',
    source: '',
    confidence: Number(risk?.confidence || 0),
    campaignKey: '',
    indicatorType: '',
    indicatorValue: '',
    evidenceRootIds: [],
    triggerWaveSweep: false,
    summary: ''
  };

  if (policy.enabled !== true) {
    return { ...base, reason: 'autonomous_enforcement_disabled', summary: 'Autonomous enforcement is not enabled for this chat.' };
  }
  if (!chatAllowed(chatId, policy.allowedChatIds)) {
    return { ...base, reason: 'chat_not_opted_in', summary: 'Chat is not in the autonomous auto-ban allowlist.' };
  }
  if (policy.paused === true) {
    return { ...base, action: 'flag', reason: 'enforcement_paused_by_admin', summary: 'Autonomous enforcement is paused by a group admin.' };
  }
  if (!target?.id || !NUMERIC_ID_RE.test(String(target.id))) {
    return { ...base, reason: 'missing_stable_identity', summary: 'Target has no stable numeric Telegram user ID.' };
  }
  if (target.is_bot === true || target.isBot === true) {
    return { ...base, reason: 'protected_bot', summary: 'Bot accounts are protected from autonomous enforcement.' };
  }
  if (policy.targetIsOwner === true) {
    return { ...base, reason: 'protected_owner', summary: 'Configured bot owners are protected from autonomous enforcement.' };
  }
  if (policy.adminLookupOk === false) {
    return { ...base, action: 'flag', reason: 'admin_lookup_failed', summary: 'Live admin check failed; failing closed to flag.' };
  }
  if (policy.targetIsAdmin === true) {
    return { ...base, reason: 'protected_admin', summary: 'Group administrators are protected from autonomous enforcement.' };
  }
  if (policy.localOverride === true || (risk?.recommended_action === 'ignore' && Number(risk?.confidence || 0) <= 10)) {
    return { ...base, reason: 'local_overturn_or_false_positive', summary: 'Local overturn or false-positive review suppresses autonomous action.' };
  }
  if (policy.findingProvenance !== 'target_authored') {
    return { ...base, action: 'flag', reason: 'not_target_authored', summary: 'Only target-authored messages can trigger autonomous enforcement.' };
  }
  if (risk?.warning_context === true || campaignMatch?.reason === 'warning_context') {
    return { ...base, reason: 'warning_or_quoted_context', summary: 'Warning or quoted scam discussion is never enforced against the reporter.' };
  }
  const concreteSignals = inferredConcreteSignalCount(risk);
  if (policy.llmOnly === true || (risk?.ai_generated === true && concreteSignals === 0)) {
    return { ...base, action: 'flag', reason: 'model_only_not_allowed', summary: 'Model-only suspicion without concrete indicators cannot authorize enforcement.' };
  }

  const minConfidence = Math.max(70, Math.min(100, Number(policy.campaignAutoBanMinConfidence || 85)));
  const banThreshold = Math.max(70, Math.min(100, Number(policy.banThreshold || 85)));
  const restrictThreshold = Math.max(50, Math.min(100, Number(policy.restrictThreshold || 75)));
  const actionThreshold = Math.max(50, Math.min(100, Number(policy.actionThreshold || 85)));
  const minWaveActors = Math.max(2, Number(policy.minWaveActors || 2));
  const canBan = policy.canBan === true;
  const canDelete = policy.canDelete === true;
  const autoDelete = policy.autoDelete === true;
  const autoRestrict = policy.autoRestrict === true;

  const safeSet = buildSafeDomainSet(policy.safeDomains);
  const riskNonSafeDomains = (Array.isArray(risk?.domains) ? risk.domains : [])
    .map((host) => normalizeExactHostname(host))
    .filter((host) => host && !isSafeHostname(host, safeSet));
  const indicators = campaignMatch?.indicators || {};
  const hasConcreteIndicator = Boolean(
    (indicators.domains?.length || 0)
    + (indicators.wallets?.length || 0)
    + (indicators.telegramTargets?.length || 0)
    + (indicators.templates?.length || 0)
    + riskNonSafeDomains.length
    + (risk?.wallets?.length || 0)
  );

  // Path 1: Confirmed scam campaign auto-ban
  const confirmed = campaignMatch?.confirmedMatch;
  const hardScam = hasHardScamSignal(risk);
  const templateScamOk = !confirmed || confirmed.indicatorType !== 'template' || risk?.is_scam === true || Number(risk?.confidence || 0) >= 70 || hardScam;
  const hasSpamOrScamContent = Boolean(
    risk?.is_scam === true
    || Number(risk?.confidence || 0) >= 70
    || hardScam
    || indicators.hasScamContent === true
  );
  const aliasSpamOk = !confirmed
    || confirmed.indicatorType !== 'ban_history_alias'
    || (hasSpamOrScamContent && (concreteSignals >= 1 || hasConcreteIndicator));
  if (confirmed && confirmed.status === 'confirmed_campaign' && Number(confirmed.confidence || 0) >= minConfidence && templateScamOk && aliasSpamOk) {
    if (!canBan) {
      if (autoDelete && canDelete) {
        return {
          ...base,
          action: 'delete_and_review',
          deleteMessages: true,
          reason: 'missing_ban_rights',
          confidence: Math.max(Number(risk?.confidence || 0), Number(confirmed.confidence || 0)),
          campaignKey: confirmed.campaignKey,
          indicatorType: confirmed.indicatorType,
          indicatorValue: confirmed.indicatorValue,
          evidenceRootIds: (confirmed.evidenceRootIds || []).slice(0, 10),
          summary: 'Confirmed campaign detected, but bot lacks ban rights; message deleted and queued for admin review.'
        };
      }
      return {
        ...base,
        action: 'flag',
        reason: 'missing_ban_rights',
        confidence: Math.max(Number(risk?.confidence || 0), Number(confirmed.confidence || 0)),
        campaignKey: confirmed.campaignKey,
        indicatorType: confirmed.indicatorType,
        indicatorValue: confirmed.indicatorValue,
        evidenceRootIds: (confirmed.evidenceRootIds || []).slice(0, 10),
        summary: 'Confirmed campaign detected, but bot lacks ban rights; flagged for admin review.'
      };
    }
    return {
      ...base,
      action: 'ban',
      deleteMessages: policy.autoDelete !== false && canDelete,
      reason: 'corroborated_scam_campaign',
      source: 'autonomous_campaign_auto_ban',
      confidence: Math.max(Number(risk?.confidence || 0), Number(confirmed.confidence || 0)),
      campaignKey: confirmed.campaignKey,
      indicatorType: confirmed.indicatorType,
      indicatorValue: confirmed.indicatorValue,
      evidenceRootIds: (confirmed.evidenceRootIds || []).slice(0, 10),
      triggerWaveSweep: confirmed.indicatorType !== 'ban_history_alias' && Number(confirmed.localWaveActorCount || 0) >= minWaveActors,
      summary: `Confirmed ${confirmed.indicatorType.replace(/_/g, ' ')} scam campaign (${confirmed.reasons?.[0] || 'corroborated evidence'}).`
    };
  }

  // Path 2: Corroborated active multi-signal scam auto-ban
  const dkgCorroborated = risk?.dkg_backed === true && (risk?.dkg_evidence?.length || 0) > 0 && risk?.strong_local_pattern === true;
  const multiSignalScam = hardScam && concreteSignals >= 3 && hasConcreteIndicator;
  const llmCorroborated = risk?.llm_corroborated === true && risk?.llm_fallback_used === true && hasConcreteIndicator && concreteSignals >= 1;
  if (
    risk?.llm_fallback_used === true
    && risk?.llm_corroborated !== true
    && risk?.llm_is_scam !== false
    && !dkgCorroborated
    && !multiSignalScam
  ) {
    return {
      ...base,
      action: 'flag',
      reason: 'uncorroborated_llm_fallback_not_allowed',
      evidenceRootIds: (risk?.dkg_evidence || []).map((item) => item?.eventId).filter(Boolean).slice(0, 10),
      summary: 'Fallback model analysis was not corroborated by concrete indicators; autonomous ban is not allowed.'
    };
  }
  if (policy.allowActiveScamAutoBan === true && risk?.is_scam === true && Number(risk?.confidence || 0) >= banThreshold && (dkgCorroborated || multiSignalScam || llmCorroborated)) {
    if (!canBan) {
      if (autoDelete && canDelete) {
        return {
          ...base,
          action: 'delete_and_review',
          deleteMessages: true,
          reason: 'missing_ban_rights',
          evidenceRootIds: (risk?.dkg_evidence || []).map((item) => item?.eventId).filter(Boolean).slice(0, 10),
          summary: 'Corroborated active scam detected, but bot lacks ban rights; message deleted and queued for review.'
        };
      }
      return {
        ...base,
        action: 'flag',
        reason: 'missing_ban_rights',
        evidenceRootIds: (risk?.dkg_evidence || []).map((item) => item?.eventId).filter(Boolean).slice(0, 10),
        summary: 'Corroborated active scam detected, but bot lacks ban rights; flagged for review.'
      };
    }
    return {
      ...base,
      action: 'ban',
      deleteMessages: policy.autoDelete !== false && canDelete,
      reason: 'corroborated_active_scam',
      source: 'corroborated_scam_auto_ban',
      confidence: Number(risk.confidence || 0),
      evidenceRootIds: (risk?.dkg_evidence || []).map((item) => item?.eventId).filter(Boolean).slice(0, 10),
      summary: llmCorroborated
        ? 'High-confidence active scam confirmed by corroborated fallback analysis and concrete indicators.'
        : dkgCorroborated
          ? 'High-confidence active scam corroborated by DKG Shared Memory evidence.'
          : 'High-confidence active scam with multiple independent deterministic signals and concrete indicator.'
    };
  }

  // Path 3: Auto-delete / restrict for high-confidence uncorroborated scam or suspected campaign
  if (policy.profile === 'monitor') {
    return {
      ...base,
      action: 'flag',
      reason: 'monitor_profile_no_enforcement',
      campaignKey: campaignMatch?.bestMatch?.campaignKey || '',
      indicatorType: campaignMatch?.bestMatch?.indicatorType || '',
      indicatorValue: campaignMatch?.bestMatch?.indicatorValue || '',
      summary: 'Monitor profile never auto-restricts or auto-deletes uncorroborated messages; flagged for review.'
    };
  }
  const bestMatch = campaignMatch?.bestMatch || null;
  const externalSuspectedCampaign = hasExternalSuspectedCorroboration(bestMatch)
    && bestMatch.indicatorType !== 'ban_history_alias'
    && (bestMatch.indicatorType !== 'template' || risk?.is_scam === true || Number(risk?.confidence || 0) >= restrictThreshold)
    && (Number(risk?.confidence || 0) >= 60 || risk?.is_scam === true || hardScam);
  const strongRestrictOk = risk?.is_scam === true
    && risk?.strong_local_pattern === true
    && (hardScam || risk?.dkg_backed === true)
    && Number(risk?.confidence || 0) >= restrictThreshold;
  const strongDeleteOk = risk?.is_scam === true
    && risk?.strong_local_pattern === true
    && (hardScam || risk?.dkg_backed === true)
    && Number(risk?.confidence || 0) >= actionThreshold;

  if (strongRestrictOk || externalSuspectedCampaign) {
    if (autoRestrict && canBan) {
      return {
        ...base,
        action: 'restrict_and_review',
        deleteMessages: autoDelete && canDelete,
        reason: 'suspected_scam_restricted_for_review',
        campaignKey: bestMatch?.campaignKey || '',
        indicatorType: bestMatch?.indicatorType || '',
        indicatorValue: bestMatch?.indicatorValue || '',
        evidenceRootIds: (bestMatch?.evidenceRootIds || []).slice(0, 10),
        summary: externalSuspectedCampaign
          ? 'Externally corroborated suspected scam campaign restricted and queued for admin review.'
          : 'High-confidence hard scam pattern restricted and queued for admin review.'
      };
    }
    if (autoDelete && canDelete && (strongDeleteOk || externalSuspectedCampaign)) {
      return {
        ...base,
        action: 'delete_and_review',
        deleteMessages: true,
        reason: 'high_confidence_scam_deleted_for_review',
        campaignKey: bestMatch?.campaignKey || '',
        indicatorType: bestMatch?.indicatorType || '',
        indicatorValue: bestMatch?.indicatorValue || '',
        evidenceRootIds: (bestMatch?.evidenceRootIds || []).slice(0, 10),
        summary: 'High-confidence scam message deleted and queued for admin review pending corroboration.'
      };
    }
  }

  return {
    ...base,
    action: 'flag',
    reason: 'below_autonomous_ban_threshold',
    campaignKey: campaignMatch?.bestMatch?.campaignKey || '',
    indicatorType: campaignMatch?.bestMatch?.indicatorType || '',
    indicatorValue: campaignMatch?.bestMatch?.indicatorValue || '',
    summary: 'Flagged for admin review; insufficient corroboration for autonomous ban.'
  };
}
