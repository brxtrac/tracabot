// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventStore } from '../src/store.js';
import { TelegramShieldBot } from '../src/telegram.js';
import { analyzeMessage } from '../src/scam-analyzer.js';
import { combineRisk } from '../src/risk-engine.js';
import { detectCampaignClusters } from '../src/campaign-detector.js';
import { extractStructuralSuspicion, mergeLlmFallbackVerdict, parseLlmScamVerdict } from '../src/scam-reasoner.js';
import { evaluateAutonomousEnforcement } from '../src/auto-ban-policy.js';
import { parseDeterministicSettingChanges } from '../src/admin-settings-actions.js';
import { sanitizeGeneralReply } from '../src/conversation.js';
import { runCoAdminTurn } from '../src/ai-admin-agent.js';
import { queryBanHistory } from '../src/admin-history-context.js';
import { reconcileCommunityEvidence } from '../src/community-evidence.js';
import { DkgClient, extractDomains } from '../src/dkg-client.js';
import { createLiveJoinCardProvider, formatJoinCardText } from '../src/join-challenge-cards.js';
import { createPublicServer } from '../src/public-server.js';

function makeTestBot({ config = {}, store, dkgOverrides = {} } = {}) {
  const calls = [];
  const dkg = {
    async queryRiskIndicators() {
      return { riskScore: 0, reportsAcrossCommunities: 0, wallets: [], domains: [], patterns: [], evidence: [], artifactEvidence: [] };
    },
    async writeEvent(event) {
      return { output: 'written', eventId: event.id, ual: 'did:dkg:context-graph:tracabot/_shared_memory', shareOperation: `swm-${event.id}` };
    },
    async validateUal() { return { ok: true, reason: 'test' }; },
    async queryAdminHistoryForActor() {
      return { hasPriorAdminAction: false, hasPriorFalsePositive: false, events: [], falsePositiveEvents: [] };
    },
    async queryCampaignModerationRoots() { return { events: [] }; },
    async queryCampaignIndicators() { return { ok: true, campaigns: [] }; },
    async querySwmBanCampaignSummary() { return { ok: true, banCount: 0, upheldCount: 0, campaignCount: 0, distinctBannedActors: 0, repeatedAliasClusters: 0 }; },
    async queryPublicCampaigns() { return []; },
    ...dkgOverrides
  };
  const bot = new TelegramShieldBot({
    config: {
      telegramToken: 'test-token',
      adminIds: new Set(['1']),
      adminUsernames: new Set(['admin']),
      botOwnerIds: new Set(),
      autoDelete: true,
      autoRestrict: true,
      autoBan: true,
      knownCampaignAutoBan: false,
      knownCampaignPatterns: [],
      autonomousCampaignAutoBan: true,
      autonomousAutoBanChats: [],
      autonomousAutoDelete: true,
      campaignMinWaveActors: 2,
      campaignWaveWindowHours: 24,
      campaignAutoBanMinConfidence: 85,
      campaignSafeDomains: [],
      warnThreshold: 60,
      restrictThreshold: 75,
      banThreshold: 90,
      actionThreshold: 85,
      proactiveScanMinutes: 30,
      telegramTimeoutMs: 30000,
      dkgQueryTimeoutMs: 4000,
      contextGraph: 'tracabot',
      agentDid: 'did:dkg:agent:test',
      conversational: false,
      llmProvider: 'off',
      llmScamReasoning: false,
      botUsername: 'tracethembot',
      joinChallenge: false,
      joinChallengeMode: 'memory-card',
      joinChallengeTtlSeconds: 60,
      joinChallengeMaxAttempts: 3,
      joinChallengeAction: 'kick',
      joinChallengeDeleteOnPass: true,
      joinChallengeDeleteBadAttempts: true,
      channelMemory: false,
      wmArtifacts: false,
      dkgReads: true,
      dkgWrites: false,
      autoPromoteEvidence: false,
      artifactOptOutChats: [],
      ...config
    },
    analyzer: analyzeMessage,
    dkg,
    store
  });
  bot.call = async (method, payload) => {
    calls.push({ method, payload });
    if (method === 'getMe') return { id: 999, username: 'tracethembot' };
    if (method === 'getChatAdministrators') return [{ user: { id: 1, username: 'admin' }, status: 'administrator' }];
    if (method === 'getChatMember') {
      if (Number(payload.user_id) === 999) {
        return { status: 'administrator', can_restrict_members: true, can_delete_messages: true };
      }
      if (Number(payload.user_id) === 1) return { status: 'administrator' };
      return { status: 'member' };
    }
    if (method === 'getChat') return { id: payload.chat_id, title: 'Demo Group', type: 'supergroup', username: 'demogroup' };
    if (method === 'sendMessage') return { message_id: calls.length + 100, chat: { id: payload.chat_id } };
    return { ok: true };
  };
  return { bot, calls };
}

test('audit regression: overturned user is not re-banned by executeAutonomousEnforcement or sweepConfirmedWaveParticipants', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-reg-overturn-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const chat = { id: -100555, title: 'Demo', type: 'supergroup' };
    const overturnedUser = { id: 7001, username: 'clearguy', first_name: 'Clear' };
    const waveUser = { id: 7002, username: 'spamtwo', first_name: 'Spam2' };

    store.append({
      id: 'ban-prior-overturned',
      event_type: 'ban_executed',
      timestamp: new Date(Date.now() - 60000).toISOString(),
      chat,
      user: overturnedUser,
      payload: { target: overturnedUser, source: 'autonomous_campaign_auto_ban', domains: ['wave-trap.example'] }
    });
    store.append({
      id: 'overturn-rec',
      event_type: 'review_overturned',
      timestamp: new Date(Date.now() - 30000).toISOString(),
      chat,
      user: { id: 1 },
      payload: {
        target_event_id: 'ban-prior-overturned',
        ban_event_id: 'ban-prior-overturned',
        reviewed_target: overturnedUser,
        reviewed_target_key: 'id:7001',
        correction_source: 'telegram_admin_auto_ban_override'
      }
    });

    const { bot, calls } = makeTestBot({ store });
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. Overturned user directly posting a campaign message must NOT be banned again
    await bot.handleMessage({
      chat,
      from: overturnedUser,
      message_id: 101,
      date: nowSec,
      text: 'Claim urgent airdrop verify your wallet at https://wave-trap.example now!'
    });
    // Seed an independent second actor so wave-trap.example becomes a confirmed campaign
    await bot.handleMessage({
      chat,
      from: waveUser,
      message_id: 102,
      date: nowSec + 1,
      text: 'Claim urgent airdrop verify your wallet at https://wave-trap.example now!'
    });
    // Also directly invoke sweepConfirmedWaveParticipants targeting overturnedUser
    await bot.sweepConfirmedWaveParticipants(
      { chat, from: waveUser, message_id: 102 },
      { policyVersion: 'v1', campaignKey: 'domain:wave-trap.example', source: 'autonomous_campaign_auto_ban', deleteMessages: true, summary: 'wave ban' },
      { waveParticipants: [{ chatId: String(chat.id), userId: '7001', messageId: 101 }] },
      { confidence: 95, scam_type: 'phishing', patterns: ['fake-airdrop'] },
      waveUser
    );

    const banned7001 = calls.filter((c) => c.method === 'banChatMember' && Number(c.payload.user_id) === 7001);
    assert.equal(banned7001.length, 0);
    await bot.shutdown();
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('audit regression: false-positive guards across analyzer, settings parser, sanitizers, and extractDomains', () => {
  const modelMsg = analyzeMessage({
    text: 'Check out our new AI model module benchmarks on github.com/origintrail/docs',
    user: { id: 501, first_name: 'a', adminUsernames: ['a', 'moderator_bob'] }
  });
  assert.equal(modelMsg.patterns?.includes('impersonation') || false, false);
  assert.equal(modelMsg.evidence.some((e) => /impersonation|resembles configured admin/i.test(e)), false);

  const toggle = parseDeterministicSettingChanges('disable join challenge on this group');
  assert.deepEqual(toggle.changes, [{ setting: 'join_challenge', value: false }]);

  const educational = sanitizeGeneralReply('For TRAC token safety, never share your seed phrase with anyone.');
  assert.match(educational, /TRAC token safety/);

  const domains = extractDomains('Email dev@company.example about README.md or main.py, visit https://phish.example/claim');
  assert.ok(domains.includes('phish.example'));
  assert.equal(domains.includes('company.example'), false);
  assert.equal(domains.includes('readme.md'), false);
  assert.equal(domains.includes('main.py'), false);
});

test('audit regression: multilingual scam survives combineRisk and warning-context DKG hit stays non-scam', () => {
  const mlAnalysis = analyzeMessage({
    text: 'Envía tu frase semilla ahora para verificar en https://drain-es.example',
    user: { id: 801 }
  });
  const combined = combineRisk({ analysis: mlAnalysis, dkgIntel: { riskScore: 0, evidence: [] } });
  assert.ok(combined.confidence >= 70, `expected >= 70, got ${combined.confidence}`);
  assert.equal(combined.is_scam, true);

  const warningAnalysis = analyzeMessage({
    text: 'Warning: scammers are sending https://known-bad.example to steal wallets, do not click!',
    user: { id: 802 }
  });
  assert.equal(warningAnalysis.warning_context, true);
  const warningRisk = combineRisk({
    analysis: warningAnalysis,
    dkgIntel: { riskScore: 95, reportsAcrossCommunities: 4, evidence: [{ eventId: 'ev-bad' }] }
  });
  assert.equal(warningRisk.is_scam, false);
  assert.equal(warningRisk.confidence, 0);
});

test('audit regression: fallback LLM is_scam false preserves llm_is_scam and allows deterministic 3-signal Path 2 ban', () => {
  const verdict = parseLlmScamVerdict('Notes {ignored: true} -> {"is_scam":false,"confidence":90,"scam_type":"unknown","english_summary":"Looks benign","matches_swm_pattern":false,"reasoning":"No scam."}');
  assert.equal(verdict?.is_scam, false);

  const merged = mergeLlmFallbackVerdict({
    risk: {
      is_scam: true,
      confidence: 92,
      concrete_signal_count: 3,
      domains: ['recover-usdt.example'],
      patterns: ['crypto-recovery-scam', 'urgency-pressure', 'impersonation']
    },
    llmOutcome: { ok: true, verdict, structural: { concreteCorroborators: ['external_domain'] } }
  });
  assert.equal(merged.llm_is_scam, false);
  assert.equal(merged.confidence, 92);

  const decision = evaluateAutonomousEnforcement({
    target: { id: 9001 },
    risk: merged,
    campaignMatch: { indicators: { domains: ['recover-usdt.example'] }, bestMatch: null, confirmedMatch: null },
    chatId: '-1001',
    policy: {
      enabled: true,
      allowActiveScamAutoBan: true,
      canBan: true,
      canDelete: true,
      autoDelete: true,
      findingProvenance: 'target_authored'
    }
  });
  assert.equal(decision.action, 'ban');
  assert.equal(decision.reason, 'corroborated_active_scam');

  const safeOnlyStruct = extractStructuralSuspicion({
    text: 'Read https://origintrail.io docs',
    risk: { domains: ['origintrail.io'] }
  });
  assert.equal(safeOnlyStruct.concreteCorroborators.includes('external_domain'), false);
});

test('audit regression: edited_message scam triggers handleMessage during pollOnce', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-reg-edit-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const { bot, calls } = makeTestBot({ store });
    const origCall = bot.call;
    bot.call = async (method, payload, opts) => {
      if (method === 'getUpdates') {
        calls.push({ method, payload });
        return [{
          update_id: 9001,
          edited_message: {
            chat: { id: -1001, title: 'Demo', type: 'supergroup' },
            from: { id: 7771, username: 'SneakyAdmin' },
            message_id: 55,
            date: Math.floor(Date.now() / 1000),
            text: 'URGENT official support: claim free USDT airdrop verify your wallet at https://edit-scam.example'
          }
        }];
      }
      return origCall(method, payload, opts);
    };
    await bot.pollOnce();
    const events = store.all();
    assert.ok(events.some((e) => ['scam_detection', 'risk_review_needed', 'fraud_finding', 'ban_executed'].includes(e.event_type)));
    assert.ok(calls.some((c) => c.method === 'getUpdates' && c.payload.allowed_updates.includes('edited_message')));
    await bot.shutdown();
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('audit regression: privacy hashing on campaignKey & wave roots + public-server filtering and read rate limits', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot', dkgWrites: false, dkgPseudonymKey: 'k'.repeat(32) });
  const targetWrite = await dkg.writeEvent({
    id: 'ev-target-ck',
    event_type: 'fraud_campaign',
    timestamp: new Date().toISOString(),
    payload: { campaign_key: 'target:id:123456', confidence: 90, evidence: ['test'] }
  });
  const ckTriple = targetWrite.triples.find((t) => t.predicate.endsWith('#campaignKey'));
  assert.ok(ckTriple);
  assert.doesNotMatch(ckTriple.object, /123456|target:id:/);

  const clusters = detectCampaignClusters({
    now: Date.now(),
    observedMessages: [
      { chat_id: '-100999', user_id: '4001', message_id: 11, text: 'URGENT claim airdrop https://evil-wave.example', observed_at: Date.now() - 5000 },
      { chat_id: '-100999', user_id: '4002', message_id: 12, text: 'URGENT claim airdrop https://evil-wave.example', observed_at: Date.now() - 4000 }
    ]
  });
  const domCluster = clusters.find((c) => c.indicatorType === 'domain');
  assert.ok(domCluster);
  assert.ok(domCluster.evidenceRootIds.every((id) => !id.includes('-100999') && !id.includes('4001')));

  const dir = mkdtempSync(join(tmpdir(), 'tracabot-reg-pub-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  store.append({
    id: 'local-only-campaign',
    event_type: 'fraud_campaign',
    timestamp: new Date().toISOString(),
    local_only: true,
    payload: { campaign_key: 'domain:secret-local.example', exact_hostnames: ['secret-local.example'], confidence: 95 }
  });
  const server = createPublicServer({
    config: { publicReadRateLimitPerHour: 2, contextGraph: 'tracabot' },
    store,
    dkg: null,
    autoPromote: false
  });
  try {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${server.address().port}`;
    const r1 = await fetch(`${base}/api/public/incidents`);
    assert.equal(r1.status, 200);
    const r2 = await fetch(`${base}/api/public/evidence/pub_missing_id_12`);
    assert.equal(r2.status, 404);
    const r3 = await fetch(`${base}/api/public/incidents`);
    assert.equal(r3.status, 429);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('audit regression: join challenge 24-digit callbacks fit 64B, reject stale rev, preserve live cache on DKG error, avoid duplicate Signal', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-reg-join-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const { bot, calls } = makeTestBot({ store, config: { joinChallenge: true, joinChallengeMode: 'memory-card' } });
    const bigChat = { id: -1001234567890123456, title: 'Big', type: 'supergroup' };
    const bigUser = { id: 12345678901234567890, username: 'biguser', first_name: 'Big' };

    await bot.startJoinChallenge({ chat: bigChat, message_id: 1 }, bigUser);
    const key = bot.challengeKey(bigChat.id, bigUser.id);
    const challenge = bot.joinChallenges.get(key);
    assert.ok(challenge?.token);

    const kb = bot.memoryCardKeyboard(bigChat.id, bigUser.id, challenge.memoryCard, challenge);
    for (const row of kb.inline_keyboard) {
      assert.ok(Buffer.byteLength(row[0].callback_data, 'utf8') <= 64);
    }

    // Wrong answer reshuffles & increments revision -> old button must be rejected as stale
    const wrongBtn = kb.inline_keyboard.find((_, i) => i !== challenge.memoryCard.answerIndex)[0];
    await bot.handleCallbackQuery({ id: 'cb-wrong', from: bigUser, message: { chat: { id: bigUser.id, type: 'private' }, message_id: 20 }, data: wrongBtn.callback_data });
    assert.equal(challenge.revision, 1);

    await bot.handleCallbackQuery({ id: 'cb-stale', from: bigUser, message: { chat: { id: bigUser.id, type: 'private' }, message_id: 20 }, data: wrongBtn.callback_data });
    assert.ok(calls.some((c) => c.method === 'answerCallbackQuery' && String(c.payload.text).includes('Buttons refreshed')));

    // Live provider outage recovery + Signal dedupe + empty record filter
    let failNow = false;
    const provider = createLiveJoinCardProvider({
      dkg: {
        config: { dkgReads: true },
        async queryPublicCampaigns() {
          if (failNow) throw new Error('timeout');
          return { campaigns: [{ ual: 'did:dkg:c:1', scam_type: 'phishing', patterns: ['wallet-drain'] }, {}] };
        }
      },
      cacheTtlMs: 60_000
    });
    const firstCards = await provider.refresh();
    assert.equal(firstCards.length, 2);
    failNow = true;
    await provider.refresh({ force: true });
    assert.equal(provider.selectCard().source, 'dkg-live');

    const rendered = formatJoinCardText(firstCards[0]);
    assert.equal(rendered.split('\n').filter((line) => line.startsWith('Signal:')).length, 1);
    await bot.shutdown();
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('audit regression: non-admin banlist/stats denied, promoted ban single-counted, and EventStore incremental cache + helpers', async () => {
  const denied = await runCoAdminTurn({
    messageText: 'show banlist please',
    isAdmin: false,
    llm: {
      async complete() {
        return { ok: true, text: JSON.stringify({ action: 'query_history', parameters: { topic: 'banlist' } }) };
      }
    }
  });
  assert.equal(denied.action, 'query_history');
  assert.match(denied.reply, /restricted to chat admins/i);

  const dir = mkdtempSync(join(tmpdir(), 'tracabot-reg-store-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const ts = new Date().toISOString();
    const events = [
      { id: 'ban-orig', event_type: 'ban_executed', timestamp: ts, chat: { id: '-1001' }, user: { id: '3001' }, payload: { target: { id: '3001' }, reason: 'scam campaign lure', enforcement_observed_from: 'telegram_chat_member' } },
      { id: 'ban-promo', event_type: 'ban_executed', timestamp: ts, chat: { id: '-1001' }, user: { id: '3001' }, payload: { target: { id: '3001' }, provenance: 'automatic_evidence_policy', source_event_id: 'ban-orig' } }
    ];
    for (const ev of events) store.append(ev);

    assert.equal(store.all().length, 2);
    store.append({ id: 'ev-3', event_type: 'review_upheld', timestamp: ts, chat: { id: '-1001' }, payload: { target_event_id: 'ban-orig' } });
    assert.equal(store.all().length, 3);
    assert.equal(store.findById('ev-3')?.id, 'ev-3');

    const hist = queryBanHistory(store.all(), { chatId: '-1001' });
    assert.equal(hist.counts.total, 1);
    assert.equal(hist.items[0].sourceKind, 'native_admin');

    const reconciled = reconcileCommunityEvidence({
      subject: { type: 'telegram_user', exact: '3001' },
      bans: store.all(),
      history: store.all()
    });
    assert.equal(reconciled.localBans, 1);
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('audit regression: production false positives (a_51_50 advisory, mod/now, 1-char admin, legit dev release) never mute/delete/ban and real scams still enforce', async () => {
  const advisoryText = "Hi @branarakic @zigadre @tomazlevak — I just submitted a private GitHub Security Advisory on OriginTrail/dkg (GHSA-hqcm-9848-jr5q, under a-51-50) for a verified security issue in DKG v10.1.3, with a PoC and a tested patch ready if you'd like it on a private fork. I'm still finishing a deeper local security review of v10.1.3 and have already verified several additional findings across other components. Happy to share them responsibly once you've had a look at this one — feel free to DM me, and let me know if you have a security bounty/grant program or handle these via GHSA credits only";
  const advisoryRisk = analyzeMessage({ text: advisoryText, user: { id: 579572435, username: 'a_51_50', first_name: 'a-51-50' } });
  assert.equal(advisoryRisk.confidence, 0);
  assert.equal(advisoryRisk.is_scam, false);
  assert.equal(advisoryRisk.has_hard_scam_signal, false);
  assert.equal(advisoryRisk.template_fingerprint, '');

  // Direct policy & LLM-reasoner edge guards
  const waveOnlySuspected = evaluateAutonomousEnforcement({
    target: { id: 579572435 },
    risk: { is_scam: false, confidence: 65, concrete_signal_count: 1, patterns: ['phishing-link'] },
    campaignMatch: {
      bestMatch: {
        campaignKey: 'template:tpl_sha256:abbb4a6b910bf758557052aa',
        indicatorType: 'template',
        status: 'suspected_campaign',
        confidence: 70,
        localWaveOnly: true,
        evidenceRootIds: ['wave:1234']
      }
    },
    chatId: '-100555',
    policy: { enabled: true, autoRestrict: true, autoDelete: true, canBan: true, canDelete: true, findingProvenance: 'target_authored' }
  });
  assert.equal(waveOnlySuspected.action, 'flag');

  const aliasSuspected = evaluateAutonomousEnforcement({
    target: { id: 579572436 },
    risk: { is_scam: false, confidence: 65, concrete_signal_count: 1, patterns: [] },
    campaignMatch: {
      bestMatch: {
        campaignKey: 'ban_history_alias:somegroup',
        indicatorType: 'ban_history_alias',
        status: 'suspected_campaign',
        confidence: 70,
        banHistoryActorCount: 1,
        evidenceRootIds: ['dkg-ban-1']
      }
    },
    chatId: '-100555',
    policy: { enabled: true, autoRestrict: true, autoDelete: true, canBan: true, canDelete: true, findingProvenance: 'target_authored' }
  });
  assert.equal(aliasSuspected.action, 'flag');

  const noHardSignalMulti = evaluateAutonomousEnforcement({
    target: { id: 579572437 },
    risk: { is_scam: true, confidence: 95, concrete_signal_count: 4, has_hard_scam_signal: false, domains: ['my-project.org'], patterns: ['urgency-pressure', 'impersonation'] },
    campaignMatch: { indicators: { domains: ['my-project.org'] }, bestMatch: null, confirmedMatch: null },
    chatId: '-100555',
    policy: { enabled: true, allowActiveScamAutoBan: true, autoRestrict: true, autoDelete: true, canBan: true, canDelete: true, findingProvenance: 'target_authored' }
  });
  assert.equal(noHardSignalMulti.action, 'flag');

  const weakLlmSingleLink = mergeLlmFallbackVerdict({
    risk: { is_scam: false, confidence: 15, evidence: ['Suspicious link or claim-link pattern'], domains: ['my-project.org'], has_hard_scam_signal: false },
    llmOutcome: {
      ok: true,
      structural: { concreteCorroborators: ['external_domain'] },
      verdict: { is_scam: true, confidence: 92, scam_type: 'phishing', english_summary: 'Link mentioned.', matches_swm_pattern: false, reasoning: 'External URL.' }
    }
  });
  assert.equal(weakLlmSingleLink.llm_corroborated, false);
  const weakLlmDecision = evaluateAutonomousEnforcement({
    target: { id: 579572438 },
    risk: weakLlmSingleLink,
    campaignMatch: null,
    chatId: '-100555',
    policy: { enabled: true, allowActiveScamAutoBan: true, canBan: true, findingProvenance: 'target_authored' }
  });
  assert.equal(weakLlmDecision.action, 'flag');

  const dir = mkdtempSync(join(tmpdir(), 'tracabot-reg-fp-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const { bot, calls } = makeTestBot({
      store,
      config: { adminUsernames: new Set(['k', 'brx86']), autonomousCampaignAutoBan: true, autoRestrict: true, autoDelete: true, autoBan: true }
    });
    const chat = { id: -100555, title: 'OriginTrail V10 Red Team', type: 'supergroup' };
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. a_51_50 advisory
    await bot.handleMessage({ chat, from: { id: 579572435, username: 'a_51_50', first_name: 'a-51-50' }, message_id: 3430, date: nowSec, text: advisoryText });
    // 2. RonsenBurnsen ("mod" + "now")
    await bot.handleMessage({ chat, from: { id: 610001, username: 'RonsenBurnsen', first_name: 'Ronsen' }, message_id: 3431, date: nowSec + 1, text: 'Hey can a mod check if the node upgrade docs are live now?' });
    // 3. Da_Magician with 1-char admin 'k'
    await bot.handleMessage({ chat, from: { id: 610002, username: 'Da_Magician', first_name: 'Da Magician' }, message_id: 3432, date: nowSec + 2, text: 'I can explain how staking works if you have questions' });
    // 4. Legitimate developers sharing release announcement twice in 1 minute
    const releaseText = 'Our official v2 release is live now at https://my-project.org — DM me if you need help with setup!';
    await bot.handleMessage({ chat, from: { id: 610003, username: 'dev_alice', first_name: 'Alice' }, message_id: 3433, date: nowSec + 3, text: releaseText });
    await bot.handleMessage({ chat, from: { id: 610004, username: 'dev_bob', first_name: 'Bob' }, message_id: 3434, date: nowSec + 4, text: releaseText });

    const fpIds = new Set([579572435, 610001, 610002, 610003, 610004]);
    assert.equal(calls.some((c) => ['banChatMember', 'restrictChatMember', 'deleteMessage'].includes(c.method) && fpIds.has(Number(c.payload.user_id || 0))), false);
    assert.equal(calls.some((c) => c.method === 'deleteMessage' && [3430, 3431, 3432, 3433, 3434].includes(c.payload.message_id)), false);
    assert.equal(store.all().some((e) => ['risk_review_needed', 'autonomous_campaign_detected'].includes(e.event_type) && fpIds.has(Number(e.user?.id || 0))), false);

    // 5. Real multi-actor airdrop/wallet scam wave STILL auto-bans!
    await bot.handleMessage({ chat, from: { id: 990001, username: 'scammer1', first_name: 'Claim1' }, message_id: 3501, date: nowSec + 10, text: 'URGENT claim your free USDT airdrop now verify your wallet at https://airdrop-steal.example' });
    await bot.handleMessage({ chat, from: { id: 990002, username: 'scammer2', first_name: 'Claim2' }, message_id: 3502, date: nowSec + 11, text: 'Hurry claim airdrop bonus connect your wallet fast at https://airdrop-steal.example' });
    const bannedIds = new Set(calls.filter((c) => c.method === 'banChatMember').map((c) => Number(c.payload.user_id)));
    assert.equal(bannedIds.has(990001), true);
    assert.equal(bannedIds.has(990002), true);
    assert.equal(fpIds.has(990001), false);

    await bot.shutdown();
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('audit regression: rejecting a pending review flag automatically unmutes falsely restricted users', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-reg-unmute-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const chat = { id: -100555, title: 'OriginTrail V10 Red Team', type: 'supergroup' };
    const fpUser = { id: 579572435, username: 'a_51_50', first_name: 'a-51-50' };
    const ts = new Date().toISOString();
    store.append({
      id: 'restrict-fp-1',
      event_type: 'restrict_executed',
      timestamp: ts,
      chat,
      user: fpUser,
      payload: { target: fpUser, target_key: 'id:579572435', source: 'tracabot_campaign_protection', confidence: 40 }
    });
    const reviewEv = {
      id: 'review-fp-1234567890',
      event_type: 'risk_review_needed',
      timestamp: ts,
      chat,
      user: fpUser,
      payload: { target: fpUser, target_key: 'id:579572435', confidence: 40, recommended_action: 'admin_review' }
    };
    store.append(reviewEv);

    const { bot, calls } = makeTestBot({ store });
    await bot.handleCallbackQuery({
      id: 'cb-reject-fp',
      from: { id: 1, username: 'admin' },
      data: `tc:v1:review-reject:1:${reviewEv.id.slice(0, 16)}`,
      message: { message_id: 90, chat }
    });

    const restoreCall = calls.find((c) => c.method === 'restrictChatMember' && Number(c.payload.user_id) === 579572435 && c.payload.until_date === 0);
    assert.ok(restoreCall);
    assert.equal(restoreCall.payload.permissions.can_send_messages, true);
    assert.ok(store.all().some((e) => e.event_type === 'restrict_restored' && Number(e.payload?.target?.id) === 579572435));
    await bot.shutdown();
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
