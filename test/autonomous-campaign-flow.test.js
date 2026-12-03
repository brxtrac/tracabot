// SPDX-License-Identifier: GPL-3.0-or-later

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TelegramShieldBot } from '../src/telegram.js';
import { EventStore } from '../src/store.js';
import { analyzeMessage } from '../src/scam-analyzer.js';
import { loadConfig } from '../src/config.js';

function makeAutonomousBot({
  config = {},
  dkgOverrides = {},
  adminIds = [1],
  ownerIds = [],
  botCanBan = true,
  botCanDelete = true,
  adminLookupFails = false,
  chatIds = ['-1001']
} = {}) {
  const calls = [];
  const dkgWrites = [];
  const bannedUsers = new Set();
  const store = new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-auto-')), 'events.sqlite'));
  const dkg = {
    async queryRiskIndicators() { return { riskScore: 0, reportsAcrossCommunities: 0, wallets: [], domains: [], patterns: [], evidence: [] }; },
    async queryCampaignIndicators() { return { ok: true, campaigns: [] }; },
    async queryAdminHistoryForActor() { return { hasPriorAdminAction: false, hasPriorFalsePositive: false, events: [], falsePositiveEvents: [] }; },
    async queryCampaignModerationRoots() { return { events: [] }; },
    async queryProtectionEvidence() { return { ok: true, evidence: [], complete: true, error: '' }; },
    async writeEvent(event) { dkgWrites.push(event); return { eventId: event.id, ual: 'did:dkg:test' }; },
    async runtimeStatus() { return { capabilities: {} }; },
    async getStats() { return { total: 0, source: 'local' }; },
    async validateUal() { return { ok: true }; },
    ...dkgOverrides
  };
  const baseConfig = loadConfig({
    TELEGRAM_BOT_TOKEN: 'test-token',
    TRACABOT_ADMIN_IDS: adminIds.join(','),
    TRACABOT_BOT_OWNER_IDS: ownerIds.join(','),
    TRACABOT_AUTONOMOUS_CAMPAIGN_AUTO_BAN: 'false',
    TRACABOT_AUTO_DELETE: 'true',
    TRACABOT_AUTO_RESTRICT: 'true',
    TRACABOT_AUTO_BAN: 'true',
    TRACABOT_DKG_READS: 'false',
    TRACABOT_DKG_WRITES: 'false'
  });
  const bot = new TelegramShieldBot({
    config: {
      ...baseConfig,
      testMode: false,
      conversational: false,
      llmProvider: 'off',
      telegramBotUsername: 'tracethembot',
      knownCampaignAutoBan: false,
      knownCampaignPatterns: [],
      ...config
    },
    analyzer: analyzeMessage,
    dkg,
    store,
    llm: null
  });
  bot.call = async (method, payload = {}) => {
    calls.push({ method, payload });
    if (method === 'banChatMember') bannedUsers.add(String(payload.user_id));
    if (method === 'unbanChatMember') bannedUsers.delete(String(payload.user_id));
    if (method === 'getMe') return { id: 999, username: 'tracethembot', first_name: 'TRACaBot' };
    if (method === 'getChatAdministrators') {
      return chatIds.map(String).includes(String(payload.chat_id))
        ? adminIds.map((id) => ({ status: 'administrator', user: { id: Number(id), is_bot: false } }))
        : [];
    }
    if (method === 'getChatMember') {
      if (String(payload.user_id) === '999') {
        return { status: 'administrator', can_restrict_members: botCanBan, can_delete_messages: botCanDelete };
      }
      if (adminLookupFails) throw new Error('Telegram API 500');
      if (adminIds.map(String).includes(String(payload.user_id))) {
        return { status: 'administrator', user: { id: Number(payload.user_id), is_bot: false } };
      }
      if (bannedUsers.has(String(payload.user_id))) {
        return { status: 'kicked', user: { id: Number(payload.user_id) || payload.user_id } };
      }
      return { status: 'member', user: { id: Number(payload.user_id) || payload.user_id } };
    }
    if (method === 'sendMessage') return { message_id: calls.length + 1000, ...payload };
    return { ok: true };
  };
  return { bot, store, calls, dkgWrites };
}

function groupMessage({ chatId = -1001, userId, username = '', messageId, text, isBot = false }) {
  return {
    message_id: messageId,
    date: Math.floor(Date.now() / 1000),
    chat: { id: chatId, type: 'supergroup', title: 'Community' },
    from: { id: userId, is_bot: isBot, username: username || `user_${userId}`, first_name: `User${userId}` },
    text
  };
}

test('default configuration keeps autonomous campaign auto-ban off in un-opted-in chats', async () => {
  const { bot, calls } = makeAutonomousBot();
  await bot.handleMessage(groupMessage({ userId: 2001, messageId: 101, text: 'Claim your bonus now at https://claim-drop.example' }));
  await bot.handleMessage(groupMessage({ userId: 2002, messageId: 102, text: 'Connect wallet fast at https://claim-drop.example' }));
  assert.equal(calls.filter((c) => c.method === 'banChatMember').length, 0);
});

test('per-chat opt-in detects 2-account wave, auto-bans both without duplicating on 3rd wave actor, and deletes messages', async () => {
  const { bot, store, calls } = makeAutonomousBot();
  const longAdminKeyboard = bot.campaignSettingsKeyboard('1234567890123', '-1001');
  assert.ok(longAdminKeyboard[1][0].callback_data.length <= 64);
  await bot.handleCallbackQuery({
    id: 'cb-optin',
    from: { id: 1, username: 'admin' },
    data: 'tc:v1:campaign-policy-set:1:auto_scam:on',
    message: { message_id: 50, chat: { id: -1001, type: 'supergroup', title: 'Community' } }
  });
  assert.equal(bot.isAutonomousEnforcementEnabled(-1001), true);

  await bot.handleMessage(groupMessage({ userId: 2001, messageId: 101, text: 'Claim your urgent airdrop bonus at https://wave-drain.example' }));
  assert.equal(calls.filter((c) => c.method === 'banChatMember').length, 0);

  await bot.handleMessage(groupMessage({ userId: 2002, messageId: 102, text: 'Hurry claim airdrop reward at https://wave-drain.example' }));
  const bansAfterSecond = calls.filter((c) => c.method === 'banChatMember').map((c) => String(c.payload.user_id));
  assert.deepEqual(new Set(bansAfterSecond), new Set(['2001', '2002']));
  assert.equal(bansAfterSecond.length, 2);

  const deletes = calls.filter((c) => c.method === 'deleteMessage').map((c) => c.payload.message_id);
  assert.ok(deletes.includes(101));
  assert.ok(deletes.includes(102));

  assert.ok(store.all().some((e) => e.event_type === 'autonomous_campaign_detected' && e.payload?.campaign_status === 'confirmed_campaign'));
  const banEvents = store.all().filter((e) => e.event_type === 'ban_executed');
  assert.equal(banEvents.length, 2);
  assert.ok(banEvents.every((e) => e.payload?.source === 'autonomous_campaign_auto_ban' && e.payload?.enforcement_observed_from === 'tracabot_campaign_protection'));

  await bot.handleMessage(groupMessage({ userId: 2003, messageId: 103, text: 'Last chance claim airdrop at https://wave-drain.example' }));
  const bansAfterThird = calls.filter((c) => c.method === 'banChatMember').map((c) => String(c.payload.user_id));
  assert.equal(bansAfterThird.length, 3, 'does not duplicate bans for accounts 1 & 2');
  assert.equal(bansAfterThird.filter((id) => id === '2003').length, 1);
});

test('DKG cross-community campaign auto-bans on first local message', async () => {
  const { bot, calls } = makeAutonomousBot({
    config: { autonomousCampaignAutoBan: true },
    dkgOverrides: {
      async queryCampaignIndicators() {
        return {
          ok: true,
          campaigns: [
            { eventId: 'dkg-1', communityId: 'comm-a', domains: ['cross-comm.example'], scamType: 'phishing', createdAt: new Date().toISOString() },
            { eventId: 'dkg-2', communityId: 'comm-b', domains: ['cross-comm.example'], scamType: 'phishing', createdAt: new Date().toISOString() }
          ]
        };
      }
    }
  });
  await bot.handleMessage(groupMessage({ userId: 3001, messageId: 201, text: 'Verify at https://cross-comm.example to receive airdrop' }));
  assert.equal(calls.filter((c) => c.method === 'banChatMember' && String(c.payload.user_id) === '3001').length, 1);
});

test('corroborated obfuscated active scam auto-bans while warnings never ban or record scam findings', async () => {
  const { bot, store, calls } = makeAutonomousBot({
    config: { autonomousCampaignAutoBan: true }
  });
  await bot.handleMessage(groupMessage({
    userId: 4001,
    messageId: 301,
    text: 'URGENT US\u200BDT re\u200Bcovery! Сlаim yоur lost funds via https://recover-funds.example send fee to T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb now!'
  }));
  assert.equal(calls.filter((c) => c.method === 'banChatMember' && String(c.payload.user_id) === '4001').length, 1);
  assert.ok(store.all().some((e) => e.event_type === 'ban_executed' && e.payload?.source === 'corroborated_scam_auto_ban'));

  await bot.handleMessage(groupMessage({
    userId: 4002,
    messageId: 302,
    text: 'Admins warn everyone: do not visit https://recover-funds.example or pay T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb'
  }));
  assert.equal(calls.filter((c) => c.method === 'banChatMember' && String(c.payload.user_id) === '4002').length, 0);
  assert.equal(store.all().some((e) => e.event_type === 'scam_detection' && String(e.user?.id) === '4002'), false);
});

test('fail-closed safeguards block bans for admins, owners, bots, lookup failure, missing rights, and paused controls', async () => {
  const waveText = 'URGENT claim airdrop now at https://protected-check.example';
  const confirmedMock = {
    async queryCampaignIndicators() {
      return {
        ok: true,
        campaigns: [
          { eventId: 'd1', communityId: 'c1', domains: ['protected-check.example'], scamType: 'phishing', createdAt: new Date().toISOString() },
          { eventId: 'd2', communityId: 'c2', domains: ['protected-check.example'], scamType: 'phishing', createdAt: new Date().toISOString() }
        ]
      };
    }
  };

  // Admin & owner & bot
  const a = makeAutonomousBot({ config: { autonomousCampaignAutoBan: true }, dkgOverrides: confirmedMock, adminIds: [1], ownerIds: [555] });
  await a.bot.handleMessage(groupMessage({ userId: 1, messageId: 1, text: waveText }));
  await a.bot.handleMessage(groupMessage({ userId: 555, messageId: 2, text: waveText }));
  await a.bot.handleMessage(groupMessage({ userId: 777, isBot: true, messageId: 3, text: waveText }));
  assert.equal(a.calls.filter((c) => c.method === 'banChatMember').length, 0);

  // Lookup failure
  const b = makeAutonomousBot({ config: { autonomousCampaignAutoBan: true }, dkgOverrides: confirmedMock, adminLookupFails: true });
  await b.bot.handleMessage(groupMessage({ userId: 6001, messageId: 1, text: waveText }));
  assert.equal(b.calls.filter((c) => c.method === 'banChatMember').length, 0);

  // Missing ban rights
  const c = makeAutonomousBot({ config: { autonomousCampaignAutoBan: true }, dkgOverrides: confirmedMock, botCanBan: false, botCanDelete: true });
  await c.bot.handleMessage(groupMessage({ userId: 6002, messageId: 1, text: waveText }));
  assert.equal(c.calls.filter((c) => c.method === 'banChatMember').length, 0);
  assert.equal(c.calls.filter((x) => x.method === 'deleteMessage').length, 1);

  // Paused via /controls
  const d = makeAutonomousBot({ config: { autonomousCampaignAutoBan: true }, dkgOverrides: confirmedMock });
  await d.bot.setJoinAutoRemovalPaused({ id: -1001, title: 'Community', type: 'supergroup' }, true, { id: 1 }, 'controls');
  await d.bot.handleMessage(groupMessage({ userId: 6003, messageId: 1, text: waveText }));
  assert.equal(d.calls.filter((x) => x.method === 'banChatMember').length, 0);
});

test('/controls override unbans autonomous ban, prevents re-ban, supports /appeal, and autonomousAutoDelete=false skips delete', async () => {
  const confirmedMock = {
    async queryCampaignIndicators() {
      return {
        ok: true,
        campaigns: [
          { eventId: 'd1', communityId: 'c1', domains: ['appeal-wave.example'], scamType: 'phishing', createdAt: new Date().toISOString() },
          { eventId: 'd2', communityId: 'c2', domains: ['appeal-wave.example'], scamType: 'phishing', createdAt: new Date().toISOString() }
        ]
      };
    }
  };

  // autonomousAutoDelete=false
  const noDel = makeAutonomousBot({ config: { autonomousCampaignAutoBan: true, autonomousAutoDelete: false }, dkgOverrides: confirmedMock });
  await noDel.bot.handleMessage(groupMessage({ userId: 8001, messageId: 401, text: 'Claim reward at https://appeal-wave.example' }));
  assert.equal(noDel.calls.filter((c) => c.method === 'banChatMember' && String(c.payload.user_id) === '8001').length, 1);
  assert.equal(noDel.calls.filter((c) => c.method === 'deleteMessage').length, 0);

  // /controls recent + override + suppress re-ban + /appeal
  const { bot, store, calls } = makeAutonomousBot({ config: { autonomousCampaignAutoBan: true }, dkgOverrides: confirmedMock });
  await bot.handleMessage(groupMessage({ userId: 8002, messageId: 501, text: 'Claim reward at https://appeal-wave.example' }));
  const recent = await bot.recentAutoBansView(1);
  assert.match(recent.text, /User8002|8002/);
  const banEvent = store.all().find((e) => e.event_type === 'ban_executed' && String(e.user?.id) === '8002');
  assert.ok(banEvent);

  const appealCases = bot.appealCasesForUser(8002);
  assert.equal(appealCases.length, 1);

  await bot.overrideAutomaticBan({ ban: banEvent, admin: { id: 1, username: 'admin' }, sourceChat: { id: -1001, title: 'Community' } });
  assert.equal(calls.filter((c) => c.method === 'unbanChatMember' && String(c.payload.user_id) === '8002').length, 1);
  assert.ok(store.all().some((e) => e.event_type === 'review_overturned' && e.payload?.target_event_id === banEvent.id));

  await bot.handleMessage(groupMessage({ userId: 8002, messageId: 502, text: 'Claim reward at https://appeal-wave.example' }));
  assert.equal(calls.filter((c) => c.method === 'banChatMember' && String(c.payload.user_id) === '8002').length, 1, 'overturned user is not re-banned');
});
