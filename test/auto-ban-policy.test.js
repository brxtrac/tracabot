// SPDX-License-Identifier: GPL-3.0-or-later

import test from 'node:test';
import assert from 'node:assert/strict';
import { AUTO_BAN_POLICY_VERSION, evaluateAutonomousEnforcement } from '../src/auto-ban-policy.js';

const BASE_POLICY = {
  enabled: true,
  allowedChatIds: [],
  paused: false,
  targetIsOwner: false,
  adminLookupOk: true,
  targetIsAdmin: false,
  localOverride: false,
  findingProvenance: 'target_authored',
  llmOnly: false,
  campaignAutoBanMinConfidence: 85,
  banThreshold: 85,
  restrictThreshold: 75,
  actionThreshold: 85,
  minWaveActors: 2,
  canBan: true,
  canDelete: true,
  autoDelete: true,
  autoRestrict: true,
  allowActiveScamAutoBan: true
};

test('evaluateAutonomousEnforcement fails closed for disabled, allowlist, pause, and protected accounts', () => {
  const target = { id: 7001, username: 'suspect' };
  const confirmed = {
    confirmedMatch: {
      campaignKey: 'domain:evil.example',
      indicatorType: 'domain',
      indicatorValue: 'evil.example',
      status: 'confirmed_campaign',
      confidence: 95,
      localWaveActorCount: 2,
      evidenceRootIds: ['r1', 'r2'],
      reasons: ['2 accounts promoted evil.example']
    }
  };
  const risk = { is_scam: true, confidence: 95, concrete_signal_count: 3, patterns: ['wallet-drain', 'urgency-pressure', 'impersonation'] };

  assert.equal(evaluateAutonomousEnforcement({ target, risk, campaignMatch: confirmed, chatId: '-1001', policy: { ...BASE_POLICY, enabled: false } }).reason, 'autonomous_enforcement_disabled');
  assert.equal(evaluateAutonomousEnforcement({ target, risk, campaignMatch: confirmed, chatId: '-1002', policy: { ...BASE_POLICY, allowedChatIds: ['-1001'] } }).reason, 'chat_not_opted_in');
  const paused = evaluateAutonomousEnforcement({ target, risk, campaignMatch: confirmed, chatId: '-1001', policy: { ...BASE_POLICY, paused: true } });
  assert.equal(paused.action, 'flag');
  assert.equal(paused.reason, 'enforcement_paused_by_admin');

  assert.equal(evaluateAutonomousEnforcement({ target: { id: 'not-numeric' }, risk, campaignMatch: confirmed, chatId: '-1001', policy: BASE_POLICY }).reason, 'missing_stable_identity');
  assert.equal(evaluateAutonomousEnforcement({ target: { id: 7001, is_bot: true }, risk, campaignMatch: confirmed, chatId: '-1001', policy: BASE_POLICY }).reason, 'protected_bot');
  assert.equal(evaluateAutonomousEnforcement({ target, risk, campaignMatch: confirmed, chatId: '-1001', policy: { ...BASE_POLICY, targetIsOwner: true } }).reason, 'protected_owner');
  assert.equal(evaluateAutonomousEnforcement({ target, risk, campaignMatch: confirmed, chatId: '-1001', policy: { ...BASE_POLICY, targetIsAdmin: true } }).reason, 'protected_admin');

  const failedLookup = evaluateAutonomousEnforcement({ target, risk, campaignMatch: confirmed, chatId: '-1001', policy: { ...BASE_POLICY, adminLookupOk: false } });
  assert.equal(failedLookup.action, 'flag');
  assert.equal(failedLookup.reason, 'admin_lookup_failed');

  assert.equal(evaluateAutonomousEnforcement({ target, risk, campaignMatch: confirmed, chatId: '-1001', policy: { ...BASE_POLICY, localOverride: true } }).reason, 'local_overturn_or_false_positive');
  assert.equal(evaluateAutonomousEnforcement({ target, risk, campaignMatch: confirmed, chatId: '-1001', policy: { ...BASE_POLICY, findingProvenance: 'questioner' } }).reason, 'not_target_authored');
  assert.equal(evaluateAutonomousEnforcement({ target, risk: { ...risk, warning_context: true }, campaignMatch: confirmed, chatId: '-1001', policy: BASE_POLICY }).reason, 'warning_or_quoted_context');

  const llmOnly = evaluateAutonomousEnforcement({ target, risk: { is_scam: true, confidence: 95, ai_generated: true, concrete_signal_count: 0, patterns: [] }, campaignMatch: null, chatId: '-1001', policy: { ...BASE_POLICY, llmOnly: true } });
  assert.equal(llmOnly.action, 'flag');
  assert.equal(llmOnly.reason, 'model_only_not_allowed');
});

test('evaluateAutonomousEnforcement Path 1 confirmed campaign auto-ban and missing-rights degradation', () => {
  const target = { id: 7002 };
  const campaignMatch = {
    confirmedMatch: {
      campaignKey: 'domain:drain.example',
      indicatorType: 'domain',
      indicatorValue: 'drain.example',
      status: 'confirmed_campaign',
      confidence: 92,
      localWaveActorCount: 2,
      evidenceRootIds: ['r1', 'r2'],
      reasons: ['2 distinct accounts promoted the same domain indicator']
    }
  };
  const decision = evaluateAutonomousEnforcement({
    target,
    risk: { is_scam: true, confidence: 65, concrete_signal_count: 1, patterns: ['phishing-link'] },
    campaignMatch,
    chatId: '-1001',
    policy: BASE_POLICY
  });
  assert.equal(decision.policyVersion, AUTO_BAN_POLICY_VERSION);
  assert.equal(decision.action, 'ban');
  assert.equal(decision.deleteMessages, true);
  assert.equal(decision.source, 'autonomous_campaign_auto_ban');
  assert.equal(decision.triggerWaveSweep, true);

  const noRightsDelete = evaluateAutonomousEnforcement({
    target,
    risk: { is_scam: true, confidence: 65, concrete_signal_count: 1, patterns: ['phishing-link'] },
    campaignMatch,
    chatId: '-1001',
    policy: { ...BASE_POLICY, canBan: false, canDelete: true, autoDelete: true }
  });
  assert.equal(noRightsDelete.action, 'delete_and_review');
  assert.equal(noRightsDelete.reason, 'missing_ban_rights');

  const noRightsFlag = evaluateAutonomousEnforcement({
    target,
    risk: { is_scam: true, confidence: 65, concrete_signal_count: 1, patterns: ['phishing-link'] },
    campaignMatch,
    chatId: '-1001',
    policy: { ...BASE_POLICY, canBan: false, canDelete: false }
  });
  assert.equal(noRightsFlag.action, 'flag');
});

test('evaluateAutonomousEnforcement Path 2 active scam ban and Path 3 restrict/delete fallback', () => {
  const target = { id: 7003 };
  const active = evaluateAutonomousEnforcement({
    target,
    risk: {
      is_scam: true,
      confidence: 92,
      concrete_signal_count: 3,
      domains: ['recover-usdt.example'],
      patterns: ['crypto-recovery-scam', 'urgency-pressure', 'impersonation']
    },
    campaignMatch: { indicators: { domains: ['recover-usdt.example'] }, bestMatch: null, confirmedMatch: null },
    chatId: '-1001',
    policy: BASE_POLICY
  });
  assert.equal(active.action, 'ban');
  assert.equal(active.source, 'corroborated_scam_auto_ban');
  assert.equal(active.deleteMessages, true);

  const dkgActive = evaluateAutonomousEnforcement({
    target,
    risk: {
      is_scam: true,
      confidence: 90,
      concrete_signal_count: 2,
      dkg_backed: true,
      dkg_evidence: [{ eventId: 'dkg-root-1' }],
      strong_local_pattern: true,
      patterns: ['wallet-drain']
    },
    campaignMatch: null,
    chatId: '-1001',
    policy: BASE_POLICY
  });
  assert.equal(dkgActive.action, 'ban');
  assert.equal(dkgActive.source, 'corroborated_scam_auto_ban');

  const suspected = evaluateAutonomousEnforcement({
    target,
    risk: { is_scam: false, confidence: 65, concrete_signal_count: 1, patterns: ['phishing-link'] },
    campaignMatch: {
      bestMatch: {
        campaignKey: 'domain:single-root.example',
        indicatorType: 'domain',
        indicatorValue: 'single-root.example',
        status: 'suspected_campaign',
        confidence: 70,
        evidenceRootIds: ['dkg-1']
      },
      confirmedMatch: null
    },
    chatId: '-1001',
    policy: BASE_POLICY
  });
  assert.equal(suspected.action, 'restrict_and_review');

  const uncorroboratedHigh = evaluateAutonomousEnforcement({
    target,
    risk: { is_scam: true, confidence: 86, concrete_signal_count: 1, strong_local_pattern: true, patterns: ['seed-phrase-theft'] },
    campaignMatch: null,
    chatId: '-1001',
    policy: { ...BASE_POLICY, autoRestrict: false, canDelete: true, autoDelete: true }
  });
  assert.equal(uncorroboratedHigh.action, 'delete_and_review');
});

test('evaluateAutonomousEnforcement fails closed for uncorroborated fallback and bans corroborated fallback with concrete indicators', () => {
  const target = { id: 7005 };

  const uncorroborated = evaluateAutonomousEnforcement({
    target,
    risk: {
      is_scam: true,
      confidence: 95,
      concrete_signal_count: 2,
      domains: ['scam-fx.example'],
      patterns: ['phishing-link', 'urgency-pressure'],
      llm_fallback_used: true,
      llm_corroborated: false
    },
    campaignMatch: null,
    chatId: '-1001',
    policy: BASE_POLICY
  });
  assert.notEqual(uncorroborated.action, 'ban');
  assert.equal(uncorroborated.action, 'flag');
  assert.equal(uncorroborated.reason, 'uncorroborated_llm_fallback_not_allowed');

  const corroborated = evaluateAutonomousEnforcement({
    target,
    risk: {
      is_scam: true,
      confidence: 90,
      concrete_signal_count: 1,
      domains: ['scam-fx.example'],
      patterns: ['phishing-link'],
      llm_fallback_used: true,
      llm_corroborated: true
    },
    campaignMatch: null,
    chatId: '-1001',
    policy: BASE_POLICY
  });
  assert.equal(corroborated.action, 'ban');
  assert.equal(corroborated.source, 'corroborated_scam_auto_ban');
  assert.equal(corroborated.summary, 'High-confidence active scam confirmed by corroborated fallback analysis and concrete indicators.');
});

test('evaluateAutonomousEnforcement bans ban_history_alias only with active spam/scam content and never on display name alone', () => {
  const target = { id: 7004, first_name: 'NovaBet VIP' };
  const aliasCampaign = {
    indicators: { domains: [], wallets: [], telegramTargets: [], templates: [], aliases: ['novabetvip'], hasScamContent: false },
    bestMatch: {
      campaignKey: 'ban_history_alias:novabetvip',
      indicatorType: 'ban_history_alias',
      indicatorValue: 'novabetvip',
      status: 'confirmed_campaign',
      confidence: 90,
      banHistoryActorCount: 3,
      evidenceRootIds: ['dkg-ban-1', 'dkg-ban-2'],
      reasons: ['3 distinct admin-banned accounts in SWM/ban history matched this ban history alias']
    },
    confirmedMatch: {
      campaignKey: 'ban_history_alias:novabetvip',
      indicatorType: 'ban_history_alias',
      indicatorValue: 'novabetvip',
      status: 'confirmed_campaign',
      confidence: 90,
      banHistoryActorCount: 3,
      evidenceRootIds: ['dkg-ban-1', 'dkg-ban-2'],
      reasons: ['3 distinct admin-banned accounts in SWM/ban history matched this ban history alias']
    }
  };

  // Name alone with no scam/spam content must NEVER ban
  const benignDecision = evaluateAutonomousEnforcement({
    target,
    risk: { is_scam: false, confidence: 0, concrete_signal_count: 0, patterns: [] },
    campaignMatch: aliasCampaign,
    chatId: '-1001',
    policy: BASE_POLICY
  });
  assert.notEqual(benignDecision.action, 'ban');

  // Active spamming/scam content + learned SWM ban-history alias DOES ban without sweeping others
  const spamDecision = evaluateAutonomousEnforcement({
    target,
    risk: { is_scam: true, confidence: 80, concrete_signal_count: 2, patterns: ['gambling-promotion', 'urgency-pressure'] },
    campaignMatch: {
      ...aliasCampaign,
      indicators: { ...aliasCampaign.indicators, hasScamContent: true }
    },
    chatId: '-1001',
    policy: BASE_POLICY
  });
  assert.equal(spamDecision.action, 'ban');
  assert.equal(spamDecision.source, 'autonomous_campaign_auto_ban');
  assert.equal(spamDecision.triggerWaveSweep, false);
});
