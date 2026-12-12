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

test('audit regression: /ban@tracethembot replying to @SangMata_BOT (300860929) bans the renamed user ID and parses dotted/username/entity alerts', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-reg-sangmata-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const chat = { id: -1001532392671, title: 'OriginTrail Community', type: 'supergroup' };
    const sangmataBot = { id: 300860929, is_bot: true, first_name: 'SangMata', username: 'SangMata_BOT' };
    const { bot, calls } = makeTestBot({ store });

    // 1. Live incident shape: /ban@tracethembot replying to @SangMata_BOT display-name alert
    await bot.handleCommand({
      chat,
      from: { id: 1, username: 'admin' },
      message_id: 216044,
      text: '/ban@tracethembot',
      reply_to_message: {
        chat,
        message_id: 216042,
        from: sangmataBot,
        text: 'User 7775380467 changed name from Elisa to GROUP HELP.'
      }
    });
    assert.ok(calls.some((c) => c.method === 'banChatMember' && String(c.payload.user_id) === '7775380467'));
    assert.equal(calls.some((c) => c.method === 'banChatMember' && String(c.payload.user_id) === '300860929'), false);
    assert.equal(calls.some((c) => c.method === 'deleteMessage' && c.payload.message_id === 216042), false);

    // 2. Dotted names preserved accurately
    await bot.handleCommand({
      chat,
      from: { id: 1, username: 'admin' },
      message_id: 216050,
      text: '/ban',
      reply_to_message: {
        chat,
        message_id: 216049,
        from: sangmataBot,
        text: 'User 7775380468 changed name from Dr. Alice to Mr. Bob.'
      }
    });
    const dotBan = store.all().find((e) => e.event_type === 'ban_executed' && String(e.user?.id) === '7775380468');
    assert.ok(dotBan);
    assert.equal(dotBan.user.sangmata.oldName, 'Dr. Alice');
    assert.equal(dotBan.user.sangmata.newName, 'Mr. Bob');

    // 3. Username change alert
    await bot.handleCommand({
      chat,
      from: { id: 1, username: 'admin' },
      message_id: 216052,
      text: '/ban',
      reply_to_message: {
        chat,
        message_id: 216051,
        from: sangmataBot,
        text: 'User 7775380469 changed username from @old_name to @new_name.'
      }
    });
    const unameBan = store.all().find((e) => e.event_type === 'ban_executed' && String(e.user?.id) === '7775380469');
    assert.ok(unameBan);
    assert.equal(unameBan.user.sangmata.field, 'username');
    assert.equal(unameBan.user.username, 'new_name');

    // 4. Verified SangMata text_mention fallback when text has no "changed name" phrase
    await bot.handleCommand({
      chat,
      from: { id: 1, username: 'admin' },
      message_id: 216054,
      text: '/ban',
      reply_to_message: {
        chat,
        message_id: 216053,
        from: sangmataBot,
        text: 'History updated for account',
        entities: [{ type: 'text_mention', offset: 20, length: 7, user: { id: 7775380470, first_name: 'RenamedScam', is_bot: false } }]
      }
    });
    assert.ok(calls.some((c) => c.method === 'banChatMember' && String(c.payload.user_id) === '7775380470'));

    // 5. Verified SangMata ID: fallback
    await bot.handleCommand({
      chat,
      from: { id: 1, username: 'admin' },
      message_id: 216056,
      text: '/ban',
      reply_to_message: {
        chat,
        message_id: 216055,
        from: sangmataBot,
        text: 'History for User ID: 7775380471\n12/07/2026: Scam Name'
      }
    });
    assert.ok(calls.some((c) => c.method === 'banChatMember' && String(c.payload.user_id) === '7775380471'));

    await bot.shutdown();
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('audit regression: proactive handleSangMataMessage trusts @SangMata_BOT (300860929) and rejects spoofed senders', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-reg-sangmata-proactive-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const chat = { id: -1001532392671, title: 'OriginTrail Community', type: 'supergroup' };
    const ts = new Date().toISOString();
    store.append({
      id: 'prior-bcgame-1',
      event_type: 'ban_executed',
      timestamp: ts,
      chat,
      user: { id: '111', first_name: 'BC GAME' },
      payload: { confidence: 95, admin_verified: true, evidence: ['prior admin ban BC GAME'] }
    });
    store.append({
      id: 'prior-bcgame-2',
      event_type: 'ban_executed',
      timestamp: ts,
      chat,
      user: { id: '222', first_name: 'BC GAME' },
      payload: { confidence: 92, admin_verified: true, evidence: ['prior admin ban BC GAME'] }
    });
    store.append({
      id: 'underlying-sangmata-finding',
      event_type: 'risk_review_needed',
      timestamp: ts,
      chat,
      user: { id: '888111222', first_name: 'BC GAME' },
      payload: { target: { id: '888111222', first_name: 'BC GAME' }, target_key: 'id:888111222', confidence: 90, recommended_action: 'admin_review' }
    });
    store.append({
      id: 'prior-target-review-upheld',
      event_type: 'review_upheld',
      timestamp: ts,
      chat,
      user: { id: 1, username: 'admin' },
      payload: {
        target_event_id: 'underlying-sangmata-finding',
        reviewed_target: { id: '888111222', first_name: 'BC GAME' },
        reviewed_target_key: 'id:888111222',
        target_chat_id: String(chat.id),
        local_approval: true,
        approval_source: 'telegram_admin_review',
        admin_verified: true,
        confidence: 96,
        community_id: String(chat.id)
      }
    });

    const { bot, calls } = makeTestBot({
      store,
      config: { knownCampaignAutoBan: true, knownCampaignPatterns: ['bc game'] },
      dkgOverrides: {
        async queryRiskIndicators() {
          return { riskScore: 70, reportsAcrossCommunities: 2, wallets: [], patterns: ['known_campaign'], evidence: [{ source: 'https://tracabot.org/ontology#event/bcgame-prior', eventId: 'bcgame-prior' }], artifactEvidence: [] };
        },
        async queryAdminHistoryForActor() {
          return {
            hasPriorAdminAction: true,
            hasPriorFalsePositive: false,
            events: [
              { eventId: 'confirmed-a', eventType: 'review_upheld', confidence: 95, adminVerified: true, exactActorMatch: true, created: ts },
              { eventId: 'admin-only-b', eventType: 'ban_executed', confidence: 90, created: ts }
            ],
            falsePositiveEvents: []
          };
        }
      }
    });
    store.append({
      id: `campaign-opt-in:${chat.id}`,
      event_type: 'campaign_policy_setting_changed',
      chat: { id: chat.id },
      payload: { campaign_policy_id: 'autonomous_scam_campaigns', enabled: true }
    });

    // Spoofed non-bot and unknown bot must be ignored
    await bot.handleMessage({
      chat,
      message_id: 5001,
      from: { id: 300860929, username: 'SangMata_BOT', is_bot: false },
      text: 'User 888111222 changed name from Innocent to BC GAME.'
    });
    await bot.handleMessage({
      chat,
      message_id: 5002,
      from: { id: 999888777, username: 'FakeSangMata_bot', is_bot: true },
      text: 'User 888111222 changed name from Innocent to BC GAME.'
    });
    assert.equal(calls.some((c) => c.method === 'banChatMember'), false);
    assert.equal(store.all().some((e) => e.event_type === 'sangmata_campaign_check'), false);

    // Verified @SangMata_BOT (300860929) is processed and triggers known-campaign auto-ban
    await bot.handleMessage({
      chat,
      message_id: 5003,
      from: { id: 300860929, username: 'SangMata_BOT', is_bot: true },
      text: 'User 888111222 changed name from Innocent to BC GAME.'
    });
    assert.ok(calls.some((c) => c.method === 'banChatMember' && String(c.payload.user_id) === '888111222'));
    assert.ok(store.all().some((e) => e.event_type === 'sangmata_campaign_check' && String(e.user?.id) === '888111222'));
    await bot.shutdown();
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('audit regression: /ban protects SangMata without ID, prioritizes reply over wallet, and ignores bare /ban', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-reg-ban-targets-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const chat = { id: -100555, title: 'Demo Group', type: 'supergroup' };
    const { bot, calls } = makeTestBot({ store });

    // 1. Replying /ban to unparseable SangMata message must refuse to ban SangMata
    await bot.handleCommand({
      chat,
      from: { id: 1, username: 'admin' },
      message_id: 6001,
      text: '/ban',
      reply_to_message: {
        chat,
        message_id: 6000,
        from: { id: 300860929, is_bot: true, username: 'SangMata_BOT' },
        text: 'No recorded name history yet.'
      }
    });
    assert.equal(calls.some((c) => c.method === 'banChatMember'), false);
    assert.ok(store.all().some((e) => e.event_type === 'ban_rejected_protected_target'));

    // 2. Replying /ban to scammer message with an EVM wallet bans the scammer, not the wallet
    await bot.handleCommand({
      chat,
      from: { id: 1, username: 'admin' },
      message_id: 6003,
      text: '/ban',
      reply_to_message: {
        chat,
        message_id: 6002,
        from: { id: 44556677, username: 'wallet_scammer', is_bot: false },
        text: 'Send funds to 0x1111111111111111111111111111111111111111 now'
      }
    });
    assert.ok(calls.some((c) => c.method === 'banChatMember' && Number(c.payload.user_id) === 44556677));

    // 3. Bare /ban with no reply never targets the admin sender
    const bansBefore = calls.filter((c) => c.method === 'banChatMember').length;
    await bot.handleCommand({
      chat,
      from: { id: 1, username: 'admin' },
      message_id: 6004,
      text: '/ban'
    });
    assert.equal(calls.filter((c) => c.method === 'banChatMember').length, bansBefore);
    assert.ok(store.all().some((e) => e.event_type === 'ban_requested_no_reply' && String(e.user?.id || '') !== '1'));
    await bot.shutdown();
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('audit regression: /ban 4xx error is caught and pollOnce dead-letters permanent/repeated failures without wedging', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-reg-deadletter-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const chat = { id: -100555, title: 'Demo Group', type: 'supergroup' };
    const { bot, calls } = makeTestBot({ store, config: { maxUpdateHandlerAttempts: 3 } });
    const origCall = bot.call;
    let queue = [];
    bot.call = async (method, payload) => {
      if (method === 'getUpdates') {
        const next = queue;
        queue = [];
        return next;
      }
      if (method === 'banChatMember' && Number(payload.user_id) === 888999) {
        const err = new Error('Telegram banChatMember failed: Bad Request: user is an administrator of the chat');
        err.telegramStatusCode = 400;
        err.telegramErrorCode = 400;
        err.telegramDescription = 'Bad Request: user is an administrator of the chat';
        throw err;
      }
      return origCall(method, payload);
    };

    // 1. /ban hitting Bad Request 400 completes cleanly, logs ban_failed, and advances offset
    queue = [{
      update_id: 9001,
      message: {
        chat,
        from: { id: 1, username: 'admin' },
        message_id: 7001,
        text: '/ban 888999'
      }
    }];
    await bot.pollOnce();
    assert.equal(bot.offset, 9002);
    assert.equal(store.pollingOffset(bot.botKey), 9002);
    assert.ok(store.all().some((e) => e.event_type === 'ban_failed'));
    assert.ok(calls.some((c) => c.method === 'sendMessage' && /Could not ban/.test(c.payload.text)));

    // 2. Permanent 400 inside handler dead-letters immediately in pollOnce
    const origHandleMessage = bot.handleMessage.bind(bot);
    bot.handleMessage = async (msg) => {
      if (msg.message_id === 7002) {
        const err = new Error('Telegram sendMessage failed: Bad Request: chat not found');
        err.telegramStatusCode = 400;
        throw err;
      }
      return origHandleMessage(msg);
    };
    queue = [
      { update_id: 9002, message: { chat, from: { id: 2, username: 'user' }, message_id: 7002, text: 'poison' } },
      { update_id: 9003, message: { chat, from: { id: 2, username: 'user' }, message_id: 7003, text: 'healthy next message' } }
    ];
    await bot.pollOnce();
    assert.equal(bot.offset, 9004);
    assert.equal(store.db.prepare('SELECT status FROM telegram_updates WHERE bot_key = ? AND update_id = ?').get(bot.botKey, 9002).status, 'dead_letter');
    assert.equal(store.db.prepare('SELECT status FROM telegram_updates WHERE bot_key = ? AND update_id = ?').get(bot.botKey, 9003).status, 'completed');

    // 3. Repeated transient errors retry up to maxUpdateHandlerAttempts (3) then dead-letter, while 429 never dead-letters
    bot.handleMessage = async (msg) => {
      if (msg.message_id === 7004) throw new Error('transient crash');
      if (msg.message_id === 7005) {
        const rateErr = new Error('Telegram sendMessage failed: Too Many Requests');
        rateErr.telegramStatusCode = 429;
        rateErr.telegramRetryAfterMs = 5000;
        throw rateErr;
      }
      return origHandleMessage(msg);
    };
    const transientUpdate = { update_id: 9004, message: { chat, from: { id: 2, username: 'user' }, message_id: 7004, text: 'boom' } };
    queue = [transientUpdate];
    await assert.rejects(() => bot.pollOnce(), /transient crash/);
    assert.equal(bot.offset, 9004);
    queue = [transientUpdate];
    await assert.rejects(() => bot.pollOnce(), /transient crash/);
    assert.equal(bot.offset, 9004);
    queue = [transientUpdate];
    await bot.pollOnce(); // Attempt 3 dead-letters
    assert.equal(bot.offset, 9005);
    assert.equal(store.db.prepare('SELECT status FROM telegram_updates WHERE bot_key = ? AND update_id = ?').get(bot.botKey, 9004).status, 'dead_letter');

    const rateUpdate = { update_id: 9005, message: { chat, from: { id: 2, username: 'user' }, message_id: 7005, text: 'rate' } };
    for (let i = 0; i < 4; i += 1) {
      queue = [rateUpdate];
      await assert.rejects(() => bot.pollOnce(), /Too Many Requests/);
    }
    assert.equal(bot.offset, 9005);
    assert.equal(store.db.prepare('SELECT status FROM telegram_updates WHERE bot_key = ? AND update_id = ?').get(bot.botKey, 9005).status, 'failed');

    await bot.shutdown();
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
