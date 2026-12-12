// SPDX-License-Identifier: GPL-3.0-or-later

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TelegramShieldBot } from '../src/telegram.js';
import { analyzeMessage } from '../src/scam-analyzer.js';
import { EventStore } from '../src/store.js';

function makeWiringBot({
  config = {},
  llm = null,
  dkgOverrides = {},
  chatAdmins = [{ user: { id: 1, username: 'admin' }, status: 'administrator' }],
  botCanBan = true,
  botCanDelete = true
} = {}) {
  const calls = [];
  const store = new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-wiring-')), 'events.jsonl'));
  const dkg = {
    async queryRiskIndicators() {
      return { riskScore: 0, reportsAcrossCommunities: 0, wallets: [], domains: [], patterns: [], evidence: [], artifactEvidence: [] };
    },
    async writeEvent(event) {
      return { output: 'written', eventId: event.id, ual: 'did:dkg:context-graph:tracabot/_shared_memory', shareOperation: `swm-${event.id}` };
    },
    async validateUal() {
      return { ok: true, reason: 'test' };
    },
    async queryAdminHistoryForActor() {
      return { hasPriorAdminAction: false, hasPriorFalsePositive: false, events: [], falsePositiveEvents: [] };
    },
    async queryCampaignModerationRoots() {
      return { events: [] };
    },
    async queryCampaignIndicators() {
      return { ok: true, campaigns: [] };
    },
    async querySwmBanCampaignSummary() {
      return { ok: true, banCount: 4, upheldCount: 2, campaignCount: 1, distinctBannedActors: 4, repeatedAliasClusters: 1 };
    },
    async queryPublicCampaigns() {
      return [];
    },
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
      llmScamReasoningMinConfidence: 85,
      llmScamReasoningRateLimitPerMin: 10,
      telegramBotUsername: 'tracethembot',
      joinChallenge: false,
      joinChallengeMode: 'memory-card',
      joinChallengeTtlSeconds: 60,
      joinChallengeMaxAttempts: 3,
      joinChallengeAction: 'kick',
      joinChallengeDeleteOnPass: true,
      joinChallengeDeleteBadAttempts: true,
      autoDeleteBotMessages: true,
      botMessageTtlSeconds: 60,
      challengeMessageTtlSeconds: 120,
      successMessageTtlSeconds: 45,
      channelMemory: false,
      wmArtifacts: false,
      dkgWrites: false,
      dkgReads: true,
      autoPromoteEvidence: false,
      artifactOptOutChats: [],
      ...config
    },
    analyzer: analyzeMessage,
    dkg,
    store,
    llm
  });
  bot.call = async (method, payload) => {
    calls.push({ method, payload });
    if (method === 'getMe') return { id: 999, username: 'tracethembot' };
    if (method === 'getChatAdministrators') return chatAdmins;
    if (method === 'getChatMember') {
      if (Number(payload.user_id) === 999) {
        return {
          status: (botCanBan || botCanDelete) ? 'administrator' : 'member',
          can_restrict_members: botCanBan,
          can_delete_messages: botCanDelete
        };
      }
      if (chatAdmins.some((admin) => Number(admin.user?.id) === Number(payload.user_id))) {
        return { status: 'administrator' };
      }
      return { status: 'member' };
    }
    if (method === 'getChat') return { id: payload.chat_id, title: 'Demo Group', type: 'supergroup', username: 'demogroup' };
    if (method === 'sendMessage') return { message_id: calls.length + 100, chat: { id: payload.chat_id } };
    return { ok: true };
  };
  return { bot, store, calls };
}

test('manual /ban on caption + text_link captures real domain and avoids impersonation pollution from default reason', async () => {
  const { bot, store, calls } = makeWiringBot();
  const chat = { id: -10011, title: 'Demo', type: 'supergroup' };
  const admin = { id: 1, username: 'admin', first_name: 'Admin' };
  const spammer = { id: 8801, username: 'promo_user', first_name: 'Promo' };

  await bot.handleMessage({
    chat,
    from: admin,
    message_id: 50,
    date: Math.floor(Date.now() / 1000),
    text: '/ban',
    reply_to_message: {
      message_id: 49,
      date: Math.floor(Date.now() / 1000),
      chat,
      from: spammer,
      photo: [{ file_id: 'photo-1' }],
      caption: 'Promo offer inside',
      caption_entities: [{ type: 'text_link', offset: 0, length: 5, url: 'https://caption-scam.example/bonus' }]
    }
  });

  assert.ok(calls.some((call) => call.method === 'banChatMember' && call.payload.user_id === 8801));
  const banEvent = store.all().find((event) => event.event_type === 'ban_executed' && event.user?.id === 8801);
  assert.ok(banEvent);
  assert.ok(banEvent.payload.exact_hostnames.includes('caption-scam.example'));
  assert.ok(!banEvent.payload.patterns?.includes('impersonation'));
});

test('strict chat profile lowers autonomous enforcement thresholds in executeAutonomousEnforcement', async () => {
  const { bot } = makeWiringBot({
    config: { banThreshold: 90, campaignAutoBanMinConfidence: 85 }
  });
  const chat = { id: -10022, title: 'Strict Group', type: 'supergroup' };
  bot.store.append({
    id: 'profile-strict-1',
    event_type: 'policy_profile_changed',
    timestamp: new Date().toISOString(),
    chat,
    payload: { target_chat_id: String(chat.id), profile: 'strict' }
  });

  const policy = bot.chatPolicy(chat.id);
  assert.equal(policy.profile, 'strict');
  assert.equal(policy.banThreshold, 85);
  assert.equal(policy.campaignAutoBanMinConfidence, 80);

  const result = await bot.executeAutonomousEnforcement(
    { chat, message_id: 77, from: { id: 8802, username: 'strict_hit' }, text: 'Claim reward at https://strict-hit.example' },
    { id: 8802, username: 'strict_hit' },
    {
      is_scam: true,
      confidence: 86,
      concrete_signal_count: 3,
      domains: ['strict-hit.example'],
      patterns: ['fake-airdrop', 'urgency-pressure', 'impersonation']
    },
    { findingProvenance: 'target_authored', policy }
  );
  assert.equal(result.action, 'ban');
});

test('default llmScamReasoning=false makes zero calls to llm.complete on incoming messages', async () => {
  let llmCalls = 0;
  const llm = {
    status: () => ({ enabled: true, provider: 'opencode-go', model: 'deepseek-v4.1-flash', reasoningEffort: 'low' }),
    async complete() {
      llmCalls += 1;
      return { ok: true, text: '{}' };
    }
  };
  const { bot } = makeWiringBot({ config: { llmScamReasoning: false }, llm });
  const chat = { id: -10033, title: 'Zero LLM Group', type: 'supergroup' };

  await bot.handleMessage({
    chat,
    from: { id: 8803, username: 'foreign_user', first_name: 'Ivan' },
    message_id: 101,
    text: 'Как подключить кошелек к OriginTrail DKG и посмотреть транзакции на https://unknown-site.example ?'
  });

  assert.equal(llmCalls, 0);
});

test('enabled opencode-go DS4.1 Flash Low fallback reasoner skips benign foreign questions, flags uncorroborated hits, and auto-bans corroborated scams', async () => {
  const llmCalls = [];
  const llm = {
    status: () => ({ enabled: true, provider: 'opencode-go', model: 'deepseek-v4.1-flash', reasoningEffort: 'low' }),
    async complete(params) {
      llmCalls.push(params);
      if (params.user.includes('scam-promo.example')) {
        return {
          ok: true,
          model: 'deepseek-v4.1-flash',
          provider: 'opencode-go',
          text: JSON.stringify({
            is_scam: true,
            confidence: 92,
            scam_type: 'trading_solicitation',
            english_summary: 'Foreign-language VIP trading deposit pitch directing to external link.',
            matches_swm_pattern: true,
            reasoning: 'External scam link paired with VIP deposit pitch.'
          })
        };
      }
      return {
        ok: true,
        model: 'deepseek-v4.1-flash',
        provider: 'opencode-go',
        text: JSON.stringify({
          is_scam: true,
          confidence: 95,
          scam_type: 'other',
          english_summary: 'Suspicious promo mention without concrete domain or wallet.',
          matches_swm_pattern: false,
          reasoning: 'Only @mention + promo cue.'
        })
      };
    }
  };

  const { bot, store, calls } = makeWiringBot({
    config: {
      llmProvider: 'opencode-go',
      llmModel: 'deepseek-v4.1-flash',
      llmReasoningEffort: 'low',
      llmScamReasoning: true,
      llmScamReasoningMinConfidence: 85,
      banThreshold: 90
    },
    llm
  });
  const chat = { id: -10044, title: 'Fallback Group', type: 'supergroup' };

  // 1) Benign foreign-language OriginTrail/DKG question -> zero LLM calls, no ban
  await bot.handleMessage({
    chat,
    from: { id: 8811, username: 'curious_ru', first_name: 'Alex' },
    message_id: 201,
    text: 'Как подключить кошелек к OriginTrail DKG? Есть ли документация по TRAC?'
  });
  assert.equal(llmCalls.length, 0);
  assert.equal(calls.some((call) => call.method === 'banChatMember' && call.payload.user_id === 8811), false);

  // 2) Mention + promo cue only (no external domain, wallet, or t.me/ target) -> uncorroborated -> flag/review only, NEVER ban
  await bot.handleMessage({
    chat,
    from: { id: 8812, username: 'mention_only', first_name: 'Promo' },
    message_id: 202,
    text: 'Эксклюзивный VIP bonus 500$ пишите мне @vip_helper_only'
  });
  assert.equal(llmCalls.length, 1);
  assert.equal(llmCalls[0].reasoningEffort, 'low');
  assert.equal(calls.some((call) => call.method === 'banChatMember' && call.payload.user_id === 8812), false);
  assert.ok(store.all().some((event) => event.event_type === 'risk_review_needed' && event.user?.id === 8812));

  // 3) Foreign-language scam WITH concrete external domain + high-confidence LLM verdict -> corroborated auto-ban + delete
  await bot.handleMessage({
    chat,
    from: { id: 8813, username: 'corroborated_scammer', first_name: 'Scammer' },
    message_id: 203,
    text: 'Присоединяйтесь к закрытому каналу и заберите бонус на https://scam-promo.example прямо сейчас'
  });
  assert.equal(llmCalls.length, 2);
  assert.ok(calls.some((call) => call.method === 'banChatMember' && call.payload.user_id === 8813));
  assert.ok(calls.some((call) => call.method === 'deleteMessage' && call.payload.message_id === 203));
});

test('live DKG memory-card join challenge pulls live DKG campaigns, unlocks in 1 tap, and falls back when DKG is empty', async () => {
  const { bot, calls } = makeWiringBot({
    config: { joinChallenge: true, joinChallengeMode: 'memory-card' },
    dkgOverrides: {
      async queryPublicCampaigns() {
        return [
          {
            publicId: 'live-pub-1',
            scamType: 'wallet_drain',
            indicators: { domains: ['secret-bad.example'], wallets: [], patterns: ['wallet-drain'] },
            confidence: 94,
            communityCount: 3,
            eventCount: 5
          }
        ];
      }
    }
  });
  const group = { id: -10055, title: 'Live DKG Group', type: 'supergroup', username: 'dkglive' };
  const newcomer = { id: 8821, username: 'new_member', first_name: 'Newcomer', is_bot: false };

  await bot.handleNewMembers({
    chat: group,
    from: { id: 1, username: 'admin' },
    new_chat_members: [newcomer]
  });
  await bot.handleMessage({ chat: { id: 8821, type: 'private' }, from: newcomer, message_id: 1, text: '/start verify_m10055_8821' });

  const dmPrompt = calls.find((call) => call.method === 'sendMessage' && call.payload.chat_id === 8821 && String(call.payload.text).includes('Live DKG Shared Memory'))?.payload;
  assert.ok(dmPrompt, 'expected live DKG memory card prompt in DM');
  assert.doesNotMatch(dmPrompt.text, /secret-bad\.example/);
  assert.match(dmPrompt.text, /did:dkg:/);

  const challenge = bot.joinChallenges.get('-10055:8821');
  const correctButton = dmPrompt.reply_markup.inline_keyboard.flat()[challenge.memoryCard.answerIndex];
  await bot.handleCallbackQuery({
    id: 'live-card-ok',
    from: newcomer,
    message: { chat: { id: 8821, type: 'private' }, message_id: dmPrompt.message_id },
    data: correctButton.callback_data
  });
  assert.equal(bot.joinChallenges.has('-10055:8821'), false);

  // Empty DKG gracefully falls back to static cards
  const fallbackSetup = makeWiringBot({
    config: { joinChallenge: true, joinChallengeMode: 'memory-card' },
    dkgOverrides: { async queryPublicCampaigns() { return []; } }
  });
  await fallbackSetup.bot.liveJoinCards.refresh({ force: true });
  const fallbackCard = fallbackSetup.bot.selectMemoryCardChallenge(-10056, { id: 8822 });
  assert.equal(fallbackCard.source, 'static-fallback');
  assert.ok(fallbackCard.options[fallbackCard.answerIndex]);
});
